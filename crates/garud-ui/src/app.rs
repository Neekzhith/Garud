//! The main Garud desktop window: calm top bar with metric pills, no-scroll
//! Bento Grid / smooth hero chart (`charts.rs`), responsive virtualized
//! process list, and slide-out inspector drawer.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use core_ipc::{
    AppInsight, AppRule, AutoRule, EventKind, EventPin, FileLockInfo, FirewallMode, ProcessRecord,
    ProcessSample, RuleSet, RuleTarget, SocketRecord, TelemetryFrame,
};

use crate::apps_dir::{
    build_publisher_groups, render_apps_directory, AppsActivityFilter, AppsDirState, AppsGrouping,
    AppsRunFilter,
};
use crate::charts::{
    event_filter_options, filter_resolved_events, render_dashboard, render_events_view,
    EventsViewFilters, PinnedChartHover, EVENT_FILTER_TYPES,
};
use crate::inspector::{render_inspector_drawer, InspectorState, InspectorTab};
use crate::lanes::{EventFilter, MetricTab, Range, TelemetrySeries};
use crate::motion;
use crate::pipe_client::{Background, OfflineKind, PipeError, UiCommand, UiEvent};
use crate::process_table::{
    matching_rule, render_process_table, rule_id_for_path, ProcessKey, ProcessTableState,
    TableEvent,
};
use crate::theme::{
    clamp_cpu_gpu_temp, clamp_disk_temp, format_dnd_remaining, load_ui_config, now_unix_ms,
    parse_hex_color, save_ui_config, type_scale, ChartScale, DashboardGrid, NetHeatThresholds,
    SamplingRate, Theme, ThemeMode, ToastCorner, ToastDurationSec, UiConfig, ACCENT_PRESETS,
    DND_PRESETS, PRESETS,
};

const MAX_VISIBLE_TOASTS: usize = 4;
// Generous cap so laptops and 1080p displays span cleanly edge-to-edge with
// comfortable padding, only framing true ultra-wide monitors (> 1920 logical px).
const APPS_CONTENT_CAP: f32 = 1920.0;
const CUSTOMIZE_CONTENT_CAP: f32 = 1920.0;
const EVENTS_CONTENT_CAP: f32 = 1920.0;

/// Centers child content horizontally within `max_w` while preserving the full
/// remaining vertical height (unlike `ui.horizontal` wrapping `ui.vertical`,
/// which collapses `available_height()` to a single row and clips ScrollAreas).
fn centered_full_height(ui: &mut egui::Ui, max_w: f32, add_contents: impl FnOnce(&mut egui::Ui)) {
    let avail = ui.available_size();
    let inner_w = avail.x.min(max_w).max(80.0);
    let inner_h = avail.y.max(40.0);
    let side_pad = ((avail.x - inner_w) * 0.5).max(0.0);
    let min = egui::pos2(ui.cursor().min.x + side_pad, ui.cursor().min.y);
    let child_rect = egui::Rect::from_min_size(min, egui::vec2(inner_w, inner_h));
    let child_resp = ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(child_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
        |ui| {
            ui.set_max_width(inner_w);
            add_contents(ui);
        },
    );
    let used_h = child_resp.response.rect.height().max(inner_h);
    ui.advance_cursor_after_rect(egui::Rect::from_min_size(
        ui.cursor().min,
        egui::vec2(avail.x, used_h),
    ));
}

/// Centers a compact single-row toolbar strip horizontally within `max_w`.
fn centered_toolbar(ui: &mut egui::Ui, max_w: f32, add_contents: impl FnOnce(&mut egui::Ui)) {
    let avail_w = ui.available_width();
    let inner_w = avail_w.min(max_w).max(80.0);
    let side_pad = ((avail_w - inner_w) * 0.5).max(0.0);
    let start_y = ui.cursor().min.y;
    let start_x = ui.cursor().min.x;
    let avail_h = ui.available_height().max(24.0);
    let child_rect = egui::Rect::from_min_size(
        egui::pos2(start_x + side_pad, start_y),
        egui::vec2(inner_w, avail_h),
    );
    let child_resp = ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(child_rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
        |ui| {
            ui.set_max_width(inner_w);
            add_contents(ui);
        },
    );
    let used_h = child_resp.response.rect.height();
    ui.advance_cursor_after_rect(egui::Rect::from_min_size(
        egui::pos2(start_x, start_y),
        egui::vec2(avail_w, used_h),
    ));
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShellTab {
    Monitor,
    Apps,
    Customize,
    Events,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CustomizeSection {
    Appearance,
    Monitors,
    Alerts,
    Tray,
}

impl CustomizeSection {
    const ITEMS: [(&'static str, CustomizeSection); 4] = [
        ("Appearance", CustomizeSection::Appearance),
        ("Monitors", CustomizeSection::Monitors),
        ("Alerts", CustomizeSection::Alerts),
        ("Tray", CustomizeSection::Tray),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToastDangerAction {
    Kill,
    Disable,
}

struct AlertToast {
    id: u64,
    kind: EventKind,
    title: &'static str,
    subject: String,
    detail: String,
    created_at: Instant,
}

/// Renders a compact elevated sub-card inside `Customize -> Alerts`.
fn alerts_section_card<R>(
    ui: &mut egui::Ui,
    theme: &Theme,
    width: f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let inner_w = (width - 26.0).max(80.0);
    egui::Frame::NONE
        .fill(theme.palette.tokens.canvas.gamma_multiply(0.55))
        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(inner_w);
            ui.set_max_width(inner_w);
            add_contents(ui)
        })
        .inner
}

/// Draws a single alert-category toggle paired with its shared event badge.
fn alert_category_toggle(
    ui: &mut egui::Ui,
    theme: &Theme,
    kind: EventKind,
    enabled: &mut bool,
    label: &str,
) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (r, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
        crate::icons::paint_event_marker(ui.painter(), r.center(), 7.0, theme, kind);
        ui.checkbox(enabled, label);
    });
}

/// Returns the short executable filename from a path or subject string.
fn exe_basename(s: &str) -> &str {
    s.rsplit(['\\', '/']).next().unwrap_or(s).trim()
}

/// Returns `true` when `Disable` (IFEO launch block) is appropriate for this event kind.
fn toast_supports_disable(kind: EventKind) -> bool {
    matches!(
        kind,
        EventKind::WebcamAccess
            | EventKind::MicrophoneAccess
            | EventKind::LocationAccess
            | EventKind::UnsignedLaunch
            | EventKind::FirewallBlock
            | EventKind::NewConnection
            | EventKind::ResourceSpike
    )
}

/// Parses `(pid, ip, port)` from a `NewConnection` event detail like
/// `"curl.exe (PID 4120) connected to 93.184.216.34:443"`.
fn parse_endpoint_from_detail(detail: &str) -> Option<(u32, String, u16)> {
    let pid = detail
        .find("(PID ")
        .and_then(|start| {
            let rest = &detail[start + 5..];
            let end = rest.find(')')?;
            rest[..end].trim().parse::<u32>().ok()
        })
        .unwrap_or(0);
    let endpoint = detail.rsplit("connected to ").next()?.trim();
    let (ip_raw, port_raw) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        (ip, port)
    } else {
        endpoint.rsplit_once(':')?
    };
    let ip = ip_raw.trim();
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let port = port_raw.trim().parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((pid, ip.to_string(), port))
}

fn digit_key_index(key: egui::Key) -> Option<usize> {
    match key {
        egui::Key::Num1 => Some(0),
        egui::Key::Num2 => Some(1),
        egui::Key::Num3 => Some(2),
        egui::Key::Num4 => Some(3),
        egui::Key::Num5 => Some(4),
        egui::Key::Num6 => Some(5),
        egui::Key::Num7 => Some(6),
        egui::Key::Num8 => Some(7),
        egui::Key::Num9 => Some(8),
        _ => None,
    }
}

fn event_dedupe_key(pin: &EventPin) -> (i64, u8, String) {
    let kind_id = match pin.kind {
        EventKind::WebcamAccess => 1,
        EventKind::MicrophoneAccess => 2,
        EventKind::LocationAccess => 3,
        EventKind::UnsignedLaunch => 4,
        EventKind::FirewallBlock => 5,
        EventKind::HostsFileEdit => 6,
        EventKind::StartupEntryEdit => 7,
        EventKind::BrowserExtensionChange => 8,
        EventKind::ResourceSpike => 9,
        EventKind::AppLaunchSummary => 10,
        EventKind::ManualPin => 11,
        EventKind::NewConnection => 12,
        EventKind::CriticalTemp => 13,
        EventKind::AppUpdated => 14,
        EventKind::NewAppLaunched => 15,
        EventKind::DriverServiceChange => 16,
    };
    (pin.timestamp_ms, kind_id, pin.subject.to_ascii_lowercase())
}

fn event_toast_title(kind: EventKind) -> &'static str {
    match kind {
        EventKind::WebcamAccess => "Camera access",
        EventKind::MicrophoneAccess => "Microphone access",
        EventKind::LocationAccess => "Location access",
        EventKind::UnsignedLaunch => "Unsigned app started",
        EventKind::HostsFileEdit => "Hosts file changed",
        EventKind::StartupEntryEdit => "Startup entry changed",
        EventKind::BrowserExtensionChange => "Browser extension changed",
        EventKind::FirewallBlock => "Firewall rule triggered",
        EventKind::ResourceSpike => "Resource spike",
        EventKind::AppLaunchSummary => "App launch summary",
        EventKind::ManualPin => "Timeline pin",
        EventKind::NewConnection => "New connection",
        EventKind::CriticalTemp => "Critical temperature",
        EventKind::AppUpdated => "App updated",
        EventKind::NewAppLaunched => "New app launched",
        EventKind::DriverServiceChange => "Driver / service changed",
    }
}

/// The window. Holds latest telemetry, process list, and the pipe worker.
pub struct GarudApp {
    ctx: egui::Context,
    background: Background,
    snapshot: Option<TelemetryFrame>,
    last_snapshot_at: Option<Instant>,
    processes: Vec<ProcessRecord>,
    historical_processes: Vec<ProcessRecord>,
    historical_query_key: Option<(i64, i64)>,
    process_samples: Vec<ProcessSample>,
    events: Vec<EventPin>,
    pin_modal_open: bool,
    pin_modal_ts_ms: i64,
    pin_modal_note: String,
    pin_modal_focus: bool,
    rules: RuleSet,
    auto_rules: Vec<AutoRule>,
    auto_rules_error: Option<String>,
    sockets: Vec<SocketRecord>,
    app_insight: Option<AppInsight>,
    file_locks: Option<(String, Vec<FileLockInfo>)>,
    action_feedback: Option<(String, bool)>,
    error: Option<PipeError>,
    series: TelemetrySeries,
    shell_tab: ShellTab,
    customize_section: CustomizeSection,
    metric_tab: MetricTab,
    range: Range,
    custom_window_sec: Option<f64>,
    event_filter: EventFilter,
    chart_frozen_ms: Option<i64>,
    chart_view_end_ms: Option<i64>,
    pinned_hover: Option<PinnedChartHover>,
    last_history_fetch: Option<Instant>,
    loading_history: bool,
    deep_zoom: bool,
    zoomed: bool,
    reset_zoom: bool,
    hover_x: Option<f64>,
    paused: bool,
    enforcement_enabled: bool,
    enforcement_pending: bool,
    passive_bypass: bool,
    monitoring_paused: bool,
    enforcement_error: Option<String>,
    ui_config: UiConfig,
    applied_theme: Option<(usize, Option<String>)>,
    accent_input: String,
    alert_prefs_synced: bool,
    services_fetched: bool,
    search: String,
    search_expanded: bool,
    offline: bool,
    table_state: ProcessTableState,
    apps_dir_state: AppsDirState,
    apps_history: Vec<ProcessRecord>,
    apps_history_query_key: Option<(i64, i64)>,
    apps_history_fetched: bool,
    selected_process: Option<ProcessKey>,
    /// Synthetic exited `ProcessRecord` when clicking a historical/exited row in `Events`.
    synthetic_exited_process: Option<ProcessRecord>,
    inspector_state: InspectorState,
    snap: Option<garud_snap::SnapController>,
    tray: Option<garud_tray::TrayController>,
    allow_quit: bool,
    events_seeded: bool,
    seen_event_keys: HashSet<(i64, u8, String)>,
    unread_events: usize,
    events_filters: EventsViewFilters,
    active_toasts: Vec<AlertToast>,
    next_toast_id: u64,
    toast_armed_action: Option<(u64, ToastDangerAction)>,
    dnd_selected_ms: Option<u64>,
    notif_excl_input: String,
    notif_pub_excl_input: String,
    detect_rule_exe_input: String,
    tray_color_input: String,
    tray_preview_textures: std::collections::HashMap<u8, (String, egui::TextureHandle)>,
    is_elevated: bool,
    update_rx: Option<std::sync::mpsc::Receiver<crate::updater::UpdateCheckOutcome>>,
    available_update: Option<crate::updater::ReleaseInfo>,
    update_status: Option<String>,
    update_banner_dismissed: bool,
}

impl GarudApp {
    /// Builds the window, restores portable config, and starts the worker.
    pub fn new(
        ctx: egui::Context,
        snap: Option<garud_snap::SnapController>,
        tray: Option<garud_tray::TrayController>,
    ) -> Self {
        let ui_config = load_ui_config();
        let initial_theme_key = (ui_config.theme_index, ui_config.accent_hex.clone());
        let accent_input = ui_config.accent_hex.clone().unwrap_or_default();
        let tray_color_input = ui_config.tray_icon_color_hex.clone().unwrap_or_default();
        Theme::from_config(&ui_config).apply(&ctx);
        let mut table_state = ProcessTableState::default();
        for name in &ui_config.disabled_apps {
            table_state.disabled_apps.insert(name.to_ascii_lowercase());
        }
        // Sync ground-truth Garud IFEO launch blocks directly from HKLM (read-only).
        for name in crate::process_table::scan_garud_ifeo_blocks() {
            table_state.disabled_apps.insert(name);
        }
        for pub_name in &ui_config.disabled_publishers {
            table_state
                .disabled_publishers
                .insert(pub_name.to_ascii_lowercase());
        }
        crate::theme::apply_ui_zoom(&ctx, ui_config.ui_scale_pct);
        let is_elevated = garud_tray::is_current_process_elevated();
        let auto_check_updates = ui_config
            .check_updates
            .or_else(crate::updater::installer_update_default)
            .unwrap_or(false);
        let update_rx = if auto_check_updates {
            Some(crate::updater::check_for_updates_async(ctx.clone()))
        } else {
            None
        };
        Self {
            ctx: ctx.clone(),
            background: Background::start(ctx),
            snapshot: None,
            last_snapshot_at: None,
            processes: Vec::new(),
            historical_processes: Vec::new(),
            historical_query_key: None,
            process_samples: Vec::new(),
            events: Vec::new(),
            pin_modal_open: false,
            pin_modal_ts_ms: 0,
            pin_modal_note: String::new(),
            pin_modal_focus: false,
            rules: RuleSet::new_empty(),
            auto_rules: Vec::new(),
            auto_rules_error: None,
            sockets: Vec::new(),
            app_insight: None,
            file_locks: None,
            action_feedback: None,
            error: None,
            series: TelemetrySeries::default(),
            shell_tab: ShellTab::Monitor,
            customize_section: CustomizeSection::Appearance,
            metric_tab: MetricTab::Cpu,
            range: Range::Live,
            custom_window_sec: None,
            event_filter: EventFilter::All,
            chart_frozen_ms: None,
            chart_view_end_ms: None,
            pinned_hover: None,
            last_history_fetch: None,
            loading_history: false,
            deep_zoom: false,
            zoomed: false,
            reset_zoom: false,
            hover_x: None,
            paused: false,
            enforcement_enabled: true,
            enforcement_pending: false,
            passive_bypass: false,
            monitoring_paused: false,
            enforcement_error: None,
            ui_config,
            applied_theme: Some(initial_theme_key),
            accent_input,
            alert_prefs_synced: false,
            services_fetched: false,
            search: String::new(),
            search_expanded: false,
            offline: true,
            table_state,
            apps_dir_state: AppsDirState::default(),
            apps_history: Vec::new(),
            apps_history_query_key: None,
            apps_history_fetched: false,
            selected_process: None,
            synthetic_exited_process: None,
            inspector_state: InspectorState::default(),
            snap,
            tray,
            allow_quit: false,
            events_seeded: false,
            seen_event_keys: HashSet::new(),
            unread_events: 0,
            events_filters: EventsViewFilters::default(),
            active_toasts: Vec::new(),
            next_toast_id: 1,
            toast_armed_action: None,
            dnd_selected_ms: None,
            notif_excl_input: String::new(),
            notif_pub_excl_input: String::new(),
            detect_rule_exe_input: String::new(),
            tray_color_input,
            tray_preview_textures: std::collections::HashMap::new(),
            is_elevated,
            update_rx,
            available_update: None,
            update_status: None,
            update_banner_dismissed: false,
        }
    }

    fn updates_enabled(&self) -> bool {
        self.ui_config
            .check_updates
            .or_else(crate::updater::installer_update_default)
            .unwrap_or(false)
    }

    fn poll_updates(&mut self) {
        let outcome = match self.update_rx.as_ref() {
            Some(rx) => match rx.try_recv() {
                Ok(out) => Some(out),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.update_rx = None;
                    None
                }
            },
            None => None,
        };
        if let Some(out) = outcome {
            self.update_rx = None;
            match out {
                crate::updater::UpdateCheckOutcome::UpdateAvailable(info) => {
                    self.update_status = Some(format!("Update available: {}", info.tag));
                    self.available_update = Some(info);
                    self.update_banner_dismissed = false;
                }
                crate::updater::UpdateCheckOutcome::UpToDate => {
                    self.update_status =
                        Some(format!("Up to date (v{})", env!("CARGO_PKG_VERSION")));
                }
                crate::updater::UpdateCheckOutcome::Error(err) => {
                    self.update_status = Some(format!("Check failed: {err}"));
                }
            }
        }
    }

    fn request_missing_icons(&mut self) {
        let missing = self.table_state.collect_missing_icon_requests(&self.processes);
        if !missing.is_empty() {
            self.background
                .send(UiCommand::FetchAppIcons { items: missing });
        }
    }

    fn poll_daemon(&mut self) {
        for event in self.background.take() {
            match event {
                UiEvent::Snapshot(frame) => {
                    let was_offline = self.offline;
                    self.offline = false;
                    self.error = None;
                    if was_offline || !self.services_fetched {
                        self.services_fetched = true;
                        self.background.send(UiCommand::FetchServices);
                    }
                    if !self.enforcement_pending {
                        self.enforcement_enabled = frame.enforcement_enabled;
                        self.passive_bypass = frame.passive_bypass;
                        self.monitoring_paused = frame.monitoring_paused;
                    }
                    if !self.paused {
                        self.last_snapshot_at = Some(Instant::now());
                        self.snapshot = Some(frame.clone());
                        self.series.push_live(frame);
                    }
                }
                UiEvent::Processes(processes) => {
                    if !self.paused {
                        self.processes = processes;
                        self.request_missing_icons();
                    }
                }
                UiEvent::ProcessHistory {
                    from_ms,
                    to_ms,
                    processes,
                } => {
                    if self.historical_query_key == Some((from_ms, to_ms)) {
                        self.historical_processes = processes;
                    } else if self.apps_history_query_key == Some((from_ms, to_ms)) {
                        self.apps_history = processes;
                    }
                }
                UiEvent::AppIcons(batch) => {
                    let resolved = batch.icons.len() + batch.unavailable.len();
                    self.table_state.ingest_app_icons(&self.ctx, batch);
                    if resolved > 0 {
                        self.request_missing_icons();
                    }
                }
                UiEvent::ProcessSamples(samples) => {
                    if !self.paused {
                        self.table_state.sparklines.record_samples(&samples);
                        self.process_samples = samples;
                    }
                }
                UiEvent::Events(events) => {
                    self.ingest_event_toasts(&events);
                    self.events = events;
                }
                UiEvent::Rules(rules) => {
                    self.rules = rules;
                    self.inspector_state.rule_btn.complete();
                }
                UiEvent::AutoRules { rules, error } => {
                    self.auto_rules = rules;
                    self.auto_rules_error = error;
                }
                UiEvent::AlertPrefs(prefs) => {
                    if !self.alert_prefs_synced {
                        self.ui_config.notifications.apply_daemon_prefs(&prefs);
                        save_ui_config(&self.ui_config);
                        self.alert_prefs_synced = true;
                    }
                }
                UiEvent::History {
                    span_seconds,
                    frames,
                } => {
                    let main_span = self.range.seconds();
                    let mini_span = self.range.minimap_span_seconds();
                    if span_seconds == main_span {
                        self.loading_history = false;
                        self.series.set_history(span_seconds, frames);
                    } else if span_seconds == mini_span {
                        self.series.set_minimap_history(span_seconds, frames);
                    }
                }
                UiEvent::Sockets(sockets) => {
                    self.sockets = sockets;
                    self.inspector_state.loading_sockets = false;
                    self.inspector_state.sockets_btn.complete();
                }
                UiEvent::AppInsights(insight) => {
                    if let Some(fv) = insight.file_version.as_ref() {
                        let friendly = if !fv.product_name.trim().is_empty() {
                            fv.product_name.trim()
                        } else if !fv.file_description.trim().is_empty() {
                            fv.file_description.trim()
                        } else {
                            ""
                        };
                        if !friendly.is_empty() && !insight.path.trim().is_empty() {
                            self.apps_dir_state
                                .friendly_names
                                .insert(insight.path.trim().to_ascii_lowercase(), friendly.to_string());
                        }
                    }
                    self.app_insight = Some(insight);
                    self.inspector_state.loading_insights = false;
                    self.inspector_state.insights_btn.complete();
                }
                UiEvent::FileLocks { path, locks } => {
                    self.file_locks = Some((path, locks));
                    self.inspector_state.loading_locks = false;
                    self.inspector_state.locks_btn.complete();
                }
                UiEvent::ActionResult { message, is_error } => {
                    self.loading_history = false;
                    self.inspector_state.loading_sockets = false;
                    self.inspector_state.loading_insights = false;
                    self.inspector_state.loading_locks = false;
                    self.inspector_state.rule_btn.complete();
                    self.inspector_state.locks_btn.complete();
                    if !is_error {
                        if let Some(app) = message.strip_prefix("Disabled app ") {
                            let clean = app.split(" (partial").next().unwrap_or(app);
                            let key = exe_basename(clean).trim().to_ascii_lowercase();
                            if !key.is_empty() && self.table_state.disabled_apps.insert(key.clone())
                            {
                                self.ui_config.disabled_apps.push(key);
                                save_ui_config(&self.ui_config);
                            }
                            for name in crate::process_table::scan_garud_ifeo_blocks() {
                                self.table_state.disabled_apps.insert(name);
                            }
                        } else if let Some(app) = message.strip_prefix("Enabled app ") {
                            let clean = app.split(" (partial").next().unwrap_or(app);
                            let key = exe_basename(clean).trim().to_ascii_lowercase();
                            self.table_state.disabled_apps.remove(&key);
                            self.ui_config
                                .disabled_apps
                                .retain(|item| !item.eq_ignore_ascii_case(&key));
                            save_ui_config(&self.ui_config);
                        } else if let Some(pub_name) = message.strip_prefix("Disabled publisher ") {
                            let key = pub_name.trim().to_ascii_lowercase();
                            if !key.is_empty()
                                && self.table_state.disabled_publishers.insert(key.clone())
                            {
                                self.ui_config.disabled_publishers.push(key);
                                save_ui_config(&self.ui_config);
                            }
                        } else if let Some(pub_name) = message.strip_prefix("Enabled publisher ") {
                            let key = pub_name.trim().to_ascii_lowercase();
                            self.table_state.disabled_publishers.remove(&key);
                            self.ui_config
                                .disabled_publishers
                                .retain(|item| !item.eq_ignore_ascii_case(&key));
                            save_ui_config(&self.ui_config);
                        }
                    }
                    self.action_feedback = Some((message, is_error));
                }
                UiEvent::Services(services) => {
                    let mut map: std::collections::HashMap<u32, Vec<core_ipc::ServiceInfo>> =
                        std::collections::HashMap::new();
                    for svc in services {
                        if let Some(pid) = svc.pid {
                            map.entry(pid).or_default().push(svc);
                        }
                    }
                    self.table_state.services_by_pid = map;
                }
                UiEvent::ProcessModules { pid, modules } => {
                    self.inspector_state.modules_cache = Some((pid, modules));
                    self.inspector_state.loading_modules = false;
                }
                UiEvent::ProcessPrivileges { pid, privileges } => {
                    self.inspector_state.privileges_cache = Some((pid, privileges));
                    self.inspector_state.loading_privileges = false;
                }
                UiEvent::ProcessHandles { pid, handles } => {
                    self.inspector_state.handles_cache = Some((pid, handles));
                    self.inspector_state.loading_handles = false;
                }
                UiEvent::EnforcementChanged { enabled, error } => {
                    self.enforcement_pending = false;
                    match error {
                        None => {
                            self.enforcement_enabled = enabled;
                            if enabled {
                                self.passive_bypass = false;
                            }
                            self.enforcement_error = None;
                            self.action_feedback = Some((
                                if enabled {
                                    "Firewall enforcement enabled".to_string()
                                } else {
                                    "Firewall enforcement paused (monitoring continues)".to_string()
                                },
                                false,
                            ));
                        }
                        Some(msg) => {
                            if msg.to_ascii_lowercase().contains("passive bypass") {
                                self.passive_bypass = true;
                                self.enforcement_enabled = false;
                            }
                            self.enforcement_error = Some(msg.clone());
                            self.action_feedback = Some((msg, true));
                        }
                    }
                }
                UiEvent::Error(err) => {
                    self.offline = true;
                    self.enforcement_pending = false;
                    self.error = Some(err);
                }
            }
        }
    }

    fn request_history_if_needed(&mut self, force: bool) {
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let due = force
            || self
                .last_history_fetch
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(15));
        if !due {
            return;
        }
        let span = self.range.seconds();
        let to_ms = snapshot.timestamp_ms;
        if let Some(resolution) = self.range.history_resolution() {
            let from_ms = to_ms.saturating_sub(span.saturating_mul(1000));
            if !self.series.has_history_for(self.range) {
                self.loading_history = true;
            }
            self.background.send(UiCommand::FetchHistory {
                span_seconds: span,
                from_ms,
                to_ms,
                resolution,
            });
        } else {
            self.loading_history = false;
        }
        let (mini_span, mini_res) = self.range.minimap_context();
        if let Some(mini_res) = mini_res {
            if mini_span != span {
                let from_ms = to_ms.saturating_sub(mini_span.saturating_mul(1000));
                self.background.send(UiCommand::FetchHistory {
                    span_seconds: mini_span,
                    from_ms,
                    to_ms,
                    resolution: mini_res,
                });
            }
        }
        self.last_history_fetch = Some(Instant::now());
    }

    fn theme(&self) -> Theme {
        Theme::from_config_with_system(&self.ui_config, self.ctx.system_theme())
    }

    fn mute_app_alerts(&mut self, name_or_path: &str) {
        let name = name_or_path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(name_or_path)
            .trim()
            .to_string();
        if name.is_empty() {
            return;
        }
        let added = self.ui_config.notifications.add_exclusion(&name);
        if added {
            save_ui_config(&self.ui_config);
            if !self.offline {
                self.alert_prefs_synced = true;
                self.background.send(UiCommand::SetAlertPrefs(
                    self.ui_config.notifications.to_daemon_prefs(),
                ));
            }
            self.action_feedback = Some((format!("Muted alerts for {name}"), false));
        } else {
            self.action_feedback = Some((format!("Alerts already muted for {name}"), false));
        }
    }

    fn render_pin_button(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let pin_enabled = !self.offline && self.snapshot.is_some();
        let fg = if pin_enabled {
            theme.palette.text
        } else {
            theme.palette.text_secondary.gamma_multiply(0.6)
        };
        let font = egui::FontId::proportional(type_scale::LABEL);
        let galley = ui.painter().layout_no_wrap("Pin".to_string(), font.clone(), fg);
        let desired = egui::vec2(galley.size().x + 38.0, 29.0);
        let sense = if pin_enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        };
        let (rect, resp) = ui.allocate_exact_size(desired, sense);
        let fill = if resp.hovered() && pin_enabled {
            theme.hover_fill()
        } else {
            theme.pill_track()
        };
        ui.painter().rect(
            rect,
            egui::CornerRadius::same(crate::theme::radius::MD as u8),
            fill,
            egui::Stroke::new(1.0, theme.border_subtle()),
            egui::StrokeKind::Inside,
        );
        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(rect.min.x + 14.0, rect.center().y),
            egui::vec2(14.5, 14.5),
        );
        crate::icons::paint_icon(ui.painter(), icon_rect, crate::icons::Icon::Pin, fg, 1.45);
        ui.painter().galley(
            egui::pos2(rect.min.x + 26.0, rect.center().y - galley.size().y * 0.5),
            galley,
            fg,
        );
        if resp
            .on_hover_text("Add a timestamped note pin on the timeline (Ctrl+Shift+N)")
            .clicked()
        {
            self.open_pin_modal();
        }
    }

    fn render_live_toggle(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let live = !self.paused;
        let (icon, label, accent, bg) = if live {
            (
                crate::icons::Icon::Live,
                "Live",
                theme.palette.success,
                theme.palette.success.gamma_multiply(if theme.palette.is_dark { 0.16 } else { 0.14 }),
            )
        } else {
            (
                crate::icons::Icon::Pause,
                "Paused",
                theme.subsystem.temp,
                theme.subsystem.temp.gamma_multiply(if theme.palette.is_dark { 0.16 } else { 0.14 }),
            )
        };
        let font = egui::FontId::proportional(type_scale::LABEL);
        let galley = ui
            .painter()
            .layout_no_wrap(label.to_string(), font.clone(), theme.palette.text);
        let desired = egui::vec2(galley.size().x + 38.0, 29.0);
        let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
        let fill = if resp.hovered() {
            accent.gamma_multiply(0.24)
        } else {
            bg
        };
        ui.painter().rect(
            rect,
            egui::CornerRadius::same(crate::theme::radius::MD as u8),
            fill,
            egui::Stroke::new(1.0, accent.gamma_multiply(0.45)),
            egui::StrokeKind::Inside,
        );
        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(rect.min.x + 14.0, rect.center().y),
            egui::vec2(13.5, 13.5),
        );
        crate::icons::paint_icon(ui.painter(), icon_rect, icon, accent, 1.45);
        ui.painter().galley(
            egui::pos2(rect.min.x + 26.0, rect.center().y - galley.size().y * 0.5),
            galley,
            theme.palette.text,
        );
        if resp
            .on_hover_text("Live UI stream (garud-daemon continues recording telemetry and history continuously in the background)")
            .clicked()
        {
            let next_live = !live;
            self.paused = !next_live;
            if next_live {
                self.chart_frozen_ms = None;
                self.chart_view_end_ms = None;
                self.pinned_hover = None;
            }
        }
    }

    fn render_title_bar(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        ui.horizontal(|ui| {
            self.control_bar_brand(ui, theme);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                self.window_controls(ui, theme);
                if self.ui_config.show_fw_toggle {
                    self.enforcement_toggle(ui, theme);
                }
                if !self.is_elevated {
                    let col = theme.subsystem.temp;
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new("Read-only · Restart as Admin")
                                    .size(type_scale::MICRO)
                                    .color(col)
                                    .strong(),
                            )
                            .fill(col.gamma_multiply(0.14))
                            .stroke(egui::Stroke::new(1.0, col.gamma_multiply(0.45)))
                            .corner_radius(egui::CornerRadius::same(10)),
                        )
                        .on_hover_text(
                            "Viewing telemetry without Administrator rights. Click to restart Garud UI elevated so you can manage processes, firewall rules, and settings.",
                        )
                        .clicked()
                    {
                        if garud_tray::relaunch_as_admin() {
                            self.allow_quit = true;
                            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                        } else {
                            self.action_feedback = Some((
                                "Elevation was cancelled. Right-click Garud UI and choose 'Run as administrator' to make changes.".to_string(),
                                true,
                            ));
                        }
                    }
                }
            });
        });
    }

    fn render_sub_bar(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        match self.shell_tab {
            ShellTab::Monitor => {
                let tabs = MetricTab::items_for_snapshot(self.snapshot.as_ref());
                let sample = self.active_tab_sample();
                let paused_readouts = self.chart_frozen_ms.is_some();
                let tab_meta: Vec<(
                    Option<String>,
                    Option<&'static str>,
                    Option<egui::Color32>,
                    Option<String>,
                )> = tabs
                    .iter()
                    .map(|(_, tab, base_tip)| {
                        format_tab_readout(
                            *tab,
                            sample,
                            base_tip.as_deref(),
                            paused_readouts,
                            theme,
                            &self.ui_config,
                        )
                    })
                    .collect();
                let tab_items: Vec<motion::TabItem<'_, MetricTab>> = tabs
                    .iter()
                    .zip(tab_meta.iter())
                    .map(|((label, val, _), (short, reserve, col, tip))| motion::TabItem {
                        label: label.as_str(),
                        value: *val,
                        icon: Some(metric_tab_icon(*val)),
                        readout: short.as_deref(),
                        readout_color: *col,
                        readout_reserve: *reserve,
                        tooltip: tip.as_deref(),
                    })
                    .collect();

                let label_font = egui::FontId::proportional(type_scale::BODY);
                let digit_font = egui::FontId::monospace(crate::theme::type_scale::MICRO);
                let tabs_w_with_digits: f32 = tab_items
                    .iter()
                    .map(|it| {
                        let lw = ui
                            .painter()
                            .layout_no_wrap(
                                it.label.to_string(),
                                label_font.clone(),
                                theme.palette.text,
                            )
                            .size()
                            .x;
                        let dw = it
                            .readout_reserve
                            .map(|r| {
                                ui.painter()
                                    .layout_no_wrap(
                                        r.to_string(),
                                        digit_font.clone(),
                                        theme.palette.text,
                                    )
                                    .size()
                                    .x
                                    + 6.0
                            })
                            .unwrap_or(0.0);
                        lw + dw + 44.0
                    })
                    .sum::<f32>()
                    + 12.0;

                let avail_w = ui.available_width();
                let show_readouts = avail_w >= (tabs_w_with_digits + 36.0) && avail_w >= 680.0;
                let right_w = 152.0;
                let wide = avail_w >= (tabs_w_with_digits + right_w + 18.0);

                if wide {
                    ui.horizontal(|ui| {
                        if motion::segmented_metric_tabs(
                            ui,
                            theme,
                            "metric_tabs",
                            &mut self.metric_tab,
                            &tab_items,
                            show_readouts,
                            paused_readouts,
                        ) {
                            self.table_state.sort_col = crate::process_table::SortColumn::Usage;
                            self.table_state.sort_asc = false;
                            self.deep_zoom = false;
                            self.reset_zoom = true;
                            self.zoomed = false;
                            // Preserve paused playhead & window across tab switches; only close stale popup.
                            self.pinned_hover = None;
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.ui_config.show_pin_btn {
                                self.render_pin_button(ui, theme);
                            }
                            if self.ui_config.show_live_toggle {
                                self.render_live_toggle(ui, theme);
                            }
                        });
                    });
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if self.ui_config.show_pin_btn {
                                self.render_pin_button(ui, theme);
                            }
                            if self.ui_config.show_live_toggle {
                                self.render_live_toggle(ui, theme);
                            }
                        });
                    });
                    ui.add_space(4.0);
                    egui::ScrollArea::horizontal()
                        .id_salt("metric_tabs_hscroll")
                        .show(ui, |ui| {
                            if motion::segmented_metric_tabs(
                                ui,
                                theme,
                                "metric_tabs",
                                &mut self.metric_tab,
                                &tab_items,
                                show_readouts,
                                paused_readouts,
                            ) {
                                self.table_state.sort_col =
                                    crate::process_table::SortColumn::Usage;
                                self.table_state.sort_asc = false;
                                self.deep_zoom = false;
                                self.reset_zoom = true;
                                self.zoomed = false;
                                // Preserve paused playhead & window across tab switches; only close stale popup.
                                self.pinned_hover = None;
                            }
                        });
                }
            }
            ShellTab::Apps => {
                let groups = build_publisher_groups(
                    &self.processes,
                    &self.apps_history,
                    &self.process_samples,
                    &self.events,
                    &self.rules,
                    &self.auto_rules,
                    &self.table_state.disabled_apps,
                    &self.table_state.disabled_publishers,
                    &self.apps_dir_state.friendly_names,
                    &self.search,
                    self.apps_dir_state.run_filter,
                    self.apps_dir_state.activity_filter,
                    self.apps_dir_state.disabled_only,
                );
                let total_apps: usize = groups.iter().map(|g| g.apps.len()).sum();
                let disabled_count = self.table_state.disabled_apps.len()
                    + self.table_state.disabled_publishers.len();
                let count_text = if self.apps_dir_state.grouping == AppsGrouping::Publisher {
                    format!("{} publishers · {} apps", groups.len(), total_apps)
                } else {
                    format!("{total_apps} apps")
                };

                centered_toolbar(ui, APPS_CONTENT_CAP, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                    let search_w = (ui.available_width() * 0.28).clamp(130.0, 220.0);
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("Search apps or publishers…")
                            .desired_width(search_w),
                    );
                    if !self.search.is_empty() && ui.small_button("×").clicked() {
                        self.search.clear();
                        edit.request_focus();
                    }

                    egui::ComboBox::from_id_salt("apps_dir_activity_filter")
                        .selected_text(self.apps_dir_state.activity_filter.label())
                        .width(126.0)
                        .show_ui(ui, |ui| {
                            for item in AppsActivityFilter::ITEMS {
                                ui.selectable_value(
                                    &mut self.apps_dir_state.activity_filter,
                                    item,
                                    item.label(),
                                );
                            }
                        });

                    let dis_label = if disabled_count > 0 {
                        format!("Disabled ({disabled_count})")
                    } else {
                        "Disabled".to_string()
                    };
                    if ui
                        .add(
                            egui::Button::new(
                                egui::RichText::new(dis_label)
                                    .size(type_scale::LABEL)
                                    .color(if self.apps_dir_state.disabled_only {
                                        theme.palette.danger
                                    } else {
                                        theme.palette.text_secondary
                                    }),
                            )
                            .fill(if self.apps_dir_state.disabled_only {
                                theme.palette.danger.gamma_multiply(0.18)
                            } else {
                                theme.pill_track()
                            })
                            .stroke(if self.apps_dir_state.disabled_only {
                                egui::Stroke::new(1.0, theme.palette.danger.gamma_multiply(0.55))
                            } else {
                                egui::Stroke::NONE
                            })
                            .corner_radius(egui::CornerRadius::same(10)),
                        )
                        .on_hover_text("Filter to apps/publishers blocked from launching")
                        .clicked()
                    {
                        self.apps_dir_state.disabled_only = !self.apps_dir_state.disabled_only;
                    }

                    let view_label = match self.apps_dir_state.grouping {
                        AppsGrouping::Publisher => {
                            format!("View: Publisher · {}", self.apps_dir_state.run_filter.label())
                        }
                        AppsGrouping::Flat => {
                            format!("View: Flat · {}", self.apps_dir_state.run_filter.label())
                        }
                    };
                    ui.menu_button(
                        egui::RichText::new(view_label)
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                        |ui| {
                            ui.label(
                                egui::RichText::new("Layout")
                                    .size(type_scale::MICRO)
                                    .color(theme.palette.text_secondary),
                            );
                            if ui
                                .selectable_label(
                                    self.apps_dir_state.grouping == AppsGrouping::Publisher,
                                    "Publisher-grouped",
                                )
                                .clicked()
                            {
                                self.apps_dir_state.grouping = AppsGrouping::Publisher;
                                ui.close();
                            }
                            if ui
                                .selectable_label(
                                    self.apps_dir_state.grouping == AppsGrouping::Flat,
                                    "Flat",
                                )
                                .clicked()
                            {
                                self.apps_dir_state.grouping = AppsGrouping::Flat;
                                ui.close();
                            }
                            ui.separator();
                            ui.label(
                                egui::RichText::new("State")
                                    .size(type_scale::MICRO)
                                    .color(theme.palette.text_secondary),
                            );
                            for rf in [
                                AppsRunFilter::All,
                                AppsRunFilter::Running,
                                AppsRunFilter::Exited,
                            ] {
                                if ui
                                    .selectable_label(
                                        self.apps_dir_state.run_filter == rf,
                                        rf.label(),
                                    )
                                    .clicked()
                                {
                                    self.apps_dir_state.run_filter = rf;
                                    ui.close();
                                }
                            }
                            if self.apps_dir_state.grouping == AppsGrouping::Publisher {
                                ui.separator();
                                if ui.button("Expand all").clicked() {
                                    self.apps_dir_state.pending_expand_all = Some(true);
                                    ui.close();
                                }
                                if ui.button("Collapse all").clicked() {
                                    self.apps_dir_state.pending_expand_all = Some(false);
                                    ui.close();
                                }
                            }
                        },
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(count_text)
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary),
                        );
                    });
                });
                });
            }
            ShellTab::Customize => {
                centered_toolbar(ui, CUSTOMIZE_CONTENT_CAP, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        motion::segmented_pills(
                            ui,
                            theme,
                            "customize_section_pills",
                            &mut self.customize_section,
                            &CustomizeSection::ITEMS,
                        );
                    });
                });
            }
            ShellTab::Events => {
                centered_toolbar(ui, EVENTS_CONTENT_CAP, |ui| {
                    let cleared_before = self.ui_config.events_cleared_before_ms;
                    let show_summaries = self.ui_config.notifications.show_launch_summaries;
                    let count = filter_resolved_events(
                        &self.events,
                        &self.processes,
                        self.event_filter,
                        &self.events_filters,
                        cleared_before,
                        show_summaries,
                    )
                    .len();
                    let (app_opts, pub_opts) = event_filter_options(
                        &self.events,
                        &self.processes,
                        cleared_before,
                        show_summaries,
                    );
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
                        let total_types = EVENT_FILTER_TYPES.len();
                        let hidden_count = self
                            .events_filters
                            .hidden_kinds
                            .iter()
                            .filter(|k| EVENT_FILTER_TYPES.iter().any(|(_, ek)| ek == *k))
                            .count();
                        let selected_count = total_types.saturating_sub(hidden_count);
                        let types_label = if hidden_count == 0 {
                            "Types (All)".to_string()
                        } else if selected_count == 0 {
                            "Types (None)".to_string()
                        } else {
                            format!("Types ({selected_count}/{total_types})")
                        };
                        egui::ComboBox::from_id_salt("events_types_multiselect")
                            .selected_text(types_label)
                            .width(142.0)
                            .show_ui(ui, |ui| {
                                ui.set_min_width(215.0);
                                ui.horizontal(|ui| {
                                    if ui.small_button("Select all").clicked() {
                                        self.events_filters.hidden_kinds.clear();
                                    }
                                    if ui.small_button("Clear").clicked() {
                                        for (_, ek) in EVENT_FILTER_TYPES {
                                            self.events_filters.hidden_kinds.insert(ek);
                                        }
                                    }
                                });
                                ui.separator();
                                for (label, ek) in EVENT_FILTER_TYPES {
                                    let mut enabled = !self.events_filters.hidden_kinds.contains(&ek);
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        let (r, _) = ui.allocate_exact_size(
                                            egui::vec2(14.0, 14.0),
                                            egui::Sense::hover(),
                                        );
                                        crate::icons::paint_event_marker(
                                            ui.painter(),
                                            r.center(),
                                            6.5,
                                            theme,
                                            ek,
                                        );
                                        if ui.checkbox(&mut enabled, label).changed() {
                                            if enabled {
                                                self.events_filters.hidden_kinds.remove(&ek);
                                            } else {
                                                self.events_filters.hidden_kinds.insert(ek);
                                            }
                                        }
                                    });
                                }
                            });
                        let search_edit = ui.add(
                            egui::TextEdit::singleline(&mut self.events_filters.search)
                                .hint_text("Search events…")
                                .desired_width(135.0),
                        );
                        if !self.events_filters.search.is_empty()
                            && ui.small_button("×").on_hover_text("Clear search").clicked()
                        {
                            self.events_filters.search.clear();
                            search_edit.request_focus();
                        }

                        let app_label = self
                            .events_filters
                            .app
                            .as_deref()
                            .unwrap_or("All apps");
                        egui::ComboBox::from_id_salt("events_app_filter")
                            .selected_text(app_label)
                            .width(105.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut self.events_filters.app, None, "All apps");
                                for app in &app_opts {
                                    ui.selectable_value(
                                        &mut self.events_filters.app,
                                        Some(app.clone()),
                                        app,
                                    );
                                }
                            });

                        let pub_label = self
                            .events_filters
                            .publisher
                            .as_deref()
                            .unwrap_or("All publishers");
                        egui::ComboBox::from_id_salt("events_pub_filter")
                            .selected_text(pub_label)
                            .width(115.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut self.events_filters.publisher,
                                    None,
                                    "All publishers",
                                );
                                for p in &pub_opts {
                                    ui.selectable_value(
                                        &mut self.events_filters.publisher,
                                        Some(p.clone()),
                                        p,
                                    );
                                }
                            });

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            self.render_pin_button(ui, theme);
                            if ui
                                .add_enabled(
                                    !self.events.is_empty(),
                                    egui::Button::new(
                                        egui::RichText::new("Clear")
                                            .size(type_scale::LABEL)
                                            .color(theme.palette.text_secondary),
                                    )
                                    .fill(theme.pill_track())
                                    .stroke(egui::Stroke::NONE)
                                    .corner_radius(egui::CornerRadius::same(8)),
                                )
                                .on_hover_text("Hide all events up to now (saved in garud-ui.json)")
                                .clicked()
                            {
                                let cutoff = self
                                    .events
                                    .iter()
                                    .map(|p| p.timestamp_ms)
                                    .max()
                                    .unwrap_or(0)
                                    .max(now_unix_ms() as i64);
                                self.ui_config.events_cleared_before_ms = Some(cutoff);
                                self.unread_events = 0;
                                self.active_toasts.clear();
                                save_ui_config(&self.ui_config);
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Mark all read")
                                            .size(type_scale::LABEL)
                                            .color(if self.unread_events > 0 {
                                                theme.palette.accent
                                            } else {
                                                theme.palette.text_secondary
                                            }),
                                    )
                                    .fill(theme.pill_track())
                                    .stroke(egui::Stroke::NONE)
                                    .corner_radius(egui::CornerRadius::same(8)),
                                )
                                .on_hover_text("Clear unread event badge")
                                .clicked()
                            {
                                self.unread_events = 0;
                                for pin in &self.events {
                                    self.seen_event_keys.insert(event_dedupe_key(pin));
                                }
                            }
                            ui.label(
                                egui::RichText::new(format!("{count} events"))
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                        });
                    });
                });
            }
        }
    }

    fn render_bottom_nav(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let items: [(ShellTab, crate::icons::Icon, String, bool); 4] = [
            (ShellTab::Monitor, crate::icons::Icon::Monitor, "Monitor".to_string(), false),
            (ShellTab::Apps, crate::icons::Icon::Apps, "Apps".to_string(), false),
            (ShellTab::Customize, crate::icons::Icon::Customize, "Customize".to_string(), false),
            (
                ShellTab::Events,
                crate::icons::Icon::Events,
                if self.unread_events > 99 {
                    "Events 99+".to_string()
                } else if self.unread_events > 0 {
                    format!("Events {}", self.unread_events)
                } else {
                    "Events".to_string()
                },
                self.unread_events > 0 && self.shell_tab != ShellTab::Events,
            ),
        ];

        let gap = 8.0;
        let avail_w = ui.available_width().max(240.0);
        let btn_w = ((avail_w - gap * 3.0) / 4.0).clamp(64.0, 180.0);
        let total_w = btn_w * 4.0 + gap * 3.0;
        let pad_left = ((avail_w - total_w) * 0.5).max(0.0);

        ui.horizontal(|ui| {
            if pad_left > 0.0 {
                ui.add_space(pad_left);
            }
            ui.spacing_mut().item_spacing.x = gap;
            for (tab, icon, label, has_unread) in items {
                let active = self.shell_tab == tab;
                let fill = if active {
                    theme.palette.accent.gamma_multiply(0.22)
                } else if has_unread {
                    theme.chart.high_a.gamma_multiply(0.16)
                } else {
                    theme.pill_track().gamma_multiply(0.6)
                };
                let stroke = egui::Stroke::new(
                    1.0,
                    if active {
                        theme.palette.accent.gamma_multiply(0.55)
                    } else if has_unread {
                        theme.chart.high_a.gamma_multiply(0.45)
                    } else {
                        egui::Color32::TRANSPARENT
                    },
                );
                let fg = if active {
                    theme.palette.text
                } else if has_unread {
                    theme.chart.high_a
                } else {
                    theme.palette.text_secondary
                };
                let (rect, resp) =
                    ui.allocate_exact_size(egui::vec2(btn_w, 38.0), egui::Sense::click());
                let bg = if resp.hovered() && !active {
                    theme.hover_fill()
                } else {
                    fill
                };
                ui.painter().rect(
                    rect,
                    egui::CornerRadius::same(crate::theme::radius::MD as u8),
                    bg,
                    stroke,
                    egui::StrokeKind::Inside,
                );
                let font = egui::FontId::proportional(type_scale::BODY);
                let galley = ui.painter().layout_no_wrap(label, font, fg);
                let icon_sz = 18.0;
                let icon_gap = 7.0;
                let content_w = icon_sz + icon_gap + galley.size().x;
                let start_x = rect.center().x - content_w * 0.5;
                let icon_rect = egui::Rect::from_center_size(
                    egui::pos2(start_x + icon_sz * 0.5, rect.center().y),
                    egui::vec2(icon_sz, icon_sz),
                );
                crate::icons::paint_icon(ui.painter(), icon_rect, icon, fg, 1.5);
                ui.painter().galley(
                    egui::pos2(
                        start_x + icon_sz + icon_gap,
                        rect.center().y - galley.size().y * 0.5,
                    ),
                    galley,
                    fg,
                );
                if tab == ShellTab::Customize
                    && self
                        .ui_config
                        .notifications
                        .dnd_remaining_ms(now_unix_ms())
                        .is_some()
                {
                    ui.painter().circle_filled(
                        egui::pos2(rect.max.x - 9.0, rect.min.y + 9.0),
                        3.5,
                        theme.subsystem.temp,
                    );
                }
                if resp.clicked() {
                    self.shell_tab = tab;
                    if tab == ShellTab::Events {
                        self.unread_events = 0;
                    }
                }
            }
        });
    }

    fn render_customize_view(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let prev_cfg = self.ui_config.clone();
        let prev_notif = self.ui_config.notifications.clone();
        let outer_w = ui.available_width().max(120.0);
        let inner_w = (outer_w - 30.0).max(90.0);
        let max_h = (ui.available_height() - 8.0).max(200.0);

        let resp = theme.card_frame(egui::Margin::same(16)).show(ui, |ui| {
            ui.set_max_width(inner_w);
            egui::ScrollArea::vertical()
                .id_salt("customize_tab_vscroll")
                .max_height(max_h)
                .auto_shrink([false, false])
                .show(ui, |ui| match self.customize_section {
                    CustomizeSection::Appearance => {
                        ui.label(
                            egui::RichText::new("Theme Mode")
                                .size(type_scale::SECTION)
                                .color(theme.palette.text)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            motion::segmented_pills(
                                ui,
                                theme,
                                "theme_mode_pills",
                                &mut self.ui_config.theme_mode,
                                &ThemeMode::ITEMS,
                            );
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new("Ctrl+T toggles Light / Dark")
                                    .size(type_scale::MICRO)
                                    .color(theme.palette.text_secondary),
                            );
                        });

                        ui.add_space(10.0);
                        ui.label(
                            egui::RichText::new("Interface Scale (Zoom)")
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            let prev_scale = self.ui_config.ui_scale_pct;
                            if ui.small_button("−").on_hover_text("Zoom out (Ctrl+-)").clicked() {
                                self.ui_config.ui_scale_pct =
                                    crate::theme::step_ui_scale_pct(prev_scale, -10);
                            }
                            ui.label(
                                egui::RichText::new(format!("{}%", self.ui_config.ui_scale_pct))
                                    .monospace()
                                    .size(type_scale::BODY)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            if ui.small_button("+").on_hover_text("Zoom in (Ctrl+=)").clicked() {
                                self.ui_config.ui_scale_pct =
                                    crate::theme::step_ui_scale_pct(prev_scale, 10);
                            }
                            if ui.small_button("Reset 100%").on_hover_text("Reset zoom (Ctrl+0)").clicked() {
                                self.ui_config.ui_scale_pct = 100;
                            }
                            if self.ui_config.ui_scale_pct != prev_scale {
                                crate::theme::apply_ui_zoom(ui.ctx(), self.ui_config.ui_scale_pct);
                                save_ui_config(&self.ui_config);
                            }
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("80%–180% · Ctrl+= / Ctrl+- / Ctrl+0")
                                    .size(type_scale::MICRO)
                                    .color(theme.palette.text_secondary),
                            );
                        });

                        ui.add_space(10.0);
                        ui.label(
                            egui::RichText::new("Theme Preset")
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        ui.horizontal_wrapped(|ui| {
                            let resolved = self
                                .ui_config
                                .theme_mode
                                .resolve_preset_index(
                                    self.ui_config.theme_index,
                                    ui.ctx().system_theme(),
                                );
                            for (index, preset) in PRESETS.iter().enumerate() {
                                if ui.selectable_label(resolved == index, preset.name).clicked() {
                                    self.ui_config.theme_index = index;
                                    self.ui_config.theme_mode = if index == 2 {
                                        ThemeMode::Light
                                    } else {
                                        ThemeMode::Dark
                                    };
                                }
                            }
                        });

                        ui.add_space(12.0);
                        ui.separator();
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new("Accent Color")
                                .size(type_scale::SECTION)
                                .color(theme.palette.text)
                                .strong(),
                        );
                        ui.add_space(6.0);

                        // 6 mini UI preview cards (tinted chart + active pill thumbnails).
                        let gap = 10.0;
                        let avail_w = ui.available_width().max(180.0);
                        let cols = if avail_w >= 620.0 {
                            3
                        } else if avail_w >= 390.0 {
                            2
                        } else {
                            1
                        };
                        let card_w = ((avail_w - gap * (cols - 1) as f32) / cols as f32)
                            .floor()
                            .clamp(140.0, 240.0);
                        let card_h = 84.0;
                        let card_inner_w = (card_w - 16.0).max(100.0);

                        for chunk in ACCENT_PRESETS.chunks(cols) {
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(gap, 0.0);
                                for &(name, hex) in chunk {
                                    let Some(col) = parse_hex_color(hex) else {
                                        continue;
                                    };
                                    let selected = self
                                        .ui_config
                                        .accent_hex
                                        .as_deref()
                                        .is_some_and(|h| h.eq_ignore_ascii_case(hex));
                                    let (rect, resp) = ui.allocate_exact_size(
                                        egui::vec2(card_w, card_h),
                                        egui::Sense::click(),
                                    );
                                    let p = ui.painter();
                                    let border_col = if selected {
                                        col
                                    } else if resp.hovered() {
                                        col.gamma_multiply(0.55)
                                    } else {
                                        theme.palette.tokens.border
                                    };
                                    p.rect(
                                        rect,
                                        egui::CornerRadius::same(8),
                                        theme.palette.tokens.elevated,
                                        egui::Stroke::new(if selected { 1.6 } else { 1.0 }, border_col),
                                        egui::StrokeKind::Inside,
                                    );

                                    // Mini window preview box inside top area.
                                    let thumb = egui::Rect::from_min_size(
                                        rect.min + egui::vec2(8.0, 8.0),
                                        egui::vec2(card_inner_w, 46.0),
                                    );
                                    p.rect(
                                        thumb,
                                        egui::CornerRadius::same(5),
                                        theme.palette.tokens.canvas,
                                        egui::Stroke::new(
                                            1.0,
                                            theme.palette.tokens.border.gamma_multiply(0.55),
                                        ),
                                        egui::StrokeKind::Inside,
                                    );
                                    // Mini pill bar (active pill tinted with accent).
                                    let pill_active = egui::Rect::from_min_size(
                                        thumb.min + egui::vec2(5.0, 5.0),
                                        egui::vec2(26.0, 9.0),
                                    );
                                    p.rect_filled(
                                        pill_active,
                                        egui::CornerRadius::same(4),
                                        col.gamma_multiply(0.28),
                                    );
                                    p.rect_stroke(
                                        pill_active,
                                        egui::CornerRadius::same(4),
                                        egui::Stroke::new(1.0, col.gamma_multiply(0.75)),
                                        egui::StrokeKind::Inside,
                                    );
                                    let pill_idle = egui::Rect::from_min_size(
                                        thumb.min + egui::vec2(35.0, 5.0),
                                        egui::vec2(20.0, 9.0),
                                    );
                                    p.rect_filled(
                                        pill_idle,
                                        egui::CornerRadius::same(4),
                                        theme.pill_track(),
                                    );
                                    let pill_idle2 = egui::Rect::from_min_size(
                                        thumb.min + egui::vec2(59.0, 5.0),
                                        egui::vec2(18.0, 9.0),
                                    );
                                    p.rect_filled(
                                        pill_idle2,
                                        egui::CornerRadius::same(4),
                                        theme.pill_track(),
                                    );

                                    // Mini tinted gradient area chart.
                                    let samples = [0.22_f32, 0.38, 0.30, 0.62, 0.50, 0.80, 0.66];
                                    let cl = thumb.min.x + 5.0;
                                    let cr = thumb.max.x - 5.0;
                                    let ct = thumb.min.y + 19.0;
                                    let cb = thumb.max.y - 4.0;
                                    let pts: Vec<egui::Pos2> = samples
                                        .iter()
                                        .enumerate()
                                        .map(|(i, &y)| {
                                            let xf = i as f32 / (samples.len() - 1) as f32;
                                            egui::pos2(cl + xf * (cr - cl), cb - y * (cb - ct))
                                        })
                                        .collect();
                                    let mut mesh = egui::Mesh::default();
                                    let top_c = col.gamma_multiply(0.30);
                                    let bot_c = egui::Color32::TRANSPARENT;
                                    for pt in &pts {
                                        let idx = mesh.vertices.len() as u32;
                                        mesh.vertices.push(egui::epaint::Vertex {
                                            pos: *pt,
                                            uv: egui::epaint::WHITE_UV,
                                            color: top_c,
                                        });
                                        mesh.vertices.push(egui::epaint::Vertex {
                                            pos: egui::pos2(pt.x, cb),
                                            uv: egui::epaint::WHITE_UV,
                                            color: bot_c,
                                        });
                                        if idx >= 2 {
                                            mesh.add_triangle(idx - 2, idx - 1, idx);
                                            mesh.add_triangle(idx - 1, idx + 1, idx);
                                        }
                                    }
                                    p.add(egui::Shape::mesh(mesh));
                                    p.add(egui::Shape::line(
                                        pts.clone(),
                                        egui::Stroke::new(1.5, col),
                                    ));
                                    if let Some(&last) = pts.last() {
                                        p.circle_filled(last, 2.2, col);
                                    }

                                    // Footer: swatch dot + name left, hex / Active right.
                                    let fy = rect.max.y - 16.0;
                                    p.circle_filled(egui::pos2(rect.min.x + 13.0, fy), 4.0, col);
                                    p.text(
                                        egui::pos2(rect.min.x + 22.0, fy),
                                        egui::Align2::LEFT_CENTER,
                                        name,
                                        egui::FontId::proportional(type_scale::LABEL),
                                        theme.palette.text,
                                    );
                                    p.text(
                                        egui::pos2(rect.max.x - 9.0, fy),
                                        egui::Align2::RIGHT_CENTER,
                                        if selected { "Active" } else { hex },
                                        egui::FontId::monospace(type_scale::MICRO),
                                        if selected {
                                            col
                                        } else {
                                            theme.palette.text_secondary
                                        },
                                    );

                                    if resp
                                        .on_hover_text(format!("Apply {name} accent ({hex})"))
                                        .clicked()
                                    {
                                        self.ui_config.accent_hex = Some(hex.to_string());
                                        self.accent_input = hex.to_string();
                                    }
                                }
                            });
                            ui.add_space(gap);
                        }

                        // Custom hex input tucked cleanly underneath.
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Custom hex:")
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                            let edit = ui.add(
                                egui::TextEdit::singleline(&mut self.accent_input)
                                    .hint_text("#38BDF8")
                                    .desired_width(100.0),
                            );
                            let enter =
                                edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if (ui.button("Apply").clicked() || enter)
                                && parse_hex_color(&self.accent_input).is_some()
                            {
                                let hex = self.accent_input.trim().to_ascii_uppercase();
                                self.ui_config.accent_hex = Some(hex.clone());
                                self.accent_input = hex;
                            }
                            if ui.button("Reset").clicked() {
                                self.ui_config.accent_hex = None;
                                self.accent_input.clear();
                            }
                        });
                    }
                    CustomizeSection::Monitors => {
                        let card_w = ui.available_width().max(180.0);
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.label(
                                egui::RichText::new("All-Mode Cards (order & visibility)")
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.add_space(6.0);
                            let order_len = self.ui_config.card_order.len();
                            let order_snapshot = self.ui_config.card_order.clone();
                            let mut swap_pair: Option<(usize, usize)> = None;
                            for (idx, id) in order_snapshot.iter().enumerate() {
                                let (label, flag): (&str, Option<&mut bool>) = match id.as_str() {
                                    "cpu" => ("CPU", Some(&mut self.ui_config.show_cpu)),
                                    "memory" => ("Memory", Some(&mut self.ui_config.show_memory)),
                                    "gpu" => ("GPU", Some(&mut self.ui_config.show_gpu)),
                                    "disk" => ("Disk", Some(&mut self.ui_config.show_disk)),
                                    "net" => ("Network", Some(&mut self.ui_config.show_net)),
                                    "events" => ("Processes", Some(&mut self.ui_config.show_events)),
                                    _ => ("", None),
                                };
                                let Some(enabled) = flag else {
                                    continue;
                                };
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(label)
                                            .size(type_scale::BODY)
                                            .color(if *enabled {
                                                theme.palette.text
                                            } else {
                                                theme.palette.text_secondary
                                            }),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add_enabled(
                                                    idx + 1 < order_len,
                                                    egui::Button::new("↓").small(),
                                                )
                                                .on_hover_text("Move card down")
                                                .clicked()
                                            {
                                                swap_pair = Some((idx, idx + 1));
                                            }
                                            if ui
                                                .add_enabled(idx > 0, egui::Button::new("↑").small())
                                                .on_hover_text("Move card up")
                                                .clicked()
                                            {
                                                swap_pair = Some((idx, idx - 1));
                                            }
                                            if render_in_use_toggle_pill(ui, theme, *enabled) {
                                                *enabled = !*enabled;
                                            }
                                        },
                                    );
                                });
                                ui.add_space(3.0);
                            }
                            if let Some((a, b)) = swap_pair {
                                self.ui_config.card_order.swap(a, b);
                            }
                        });

                        ui.add_space(8.0);
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.label(
                                egui::RichText::new("App Controls")
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.add_space(4.0);
                            for (label, flag) in [
                                ("Firewall Toggle", &mut self.ui_config.show_fw_toggle),
                                ("Live Stream Toggle", &mut self.ui_config.show_live_toggle),
                                ("Timeline Pin Button", &mut self.ui_config.show_pin_btn),
                                ("CPU Idle Overlay", &mut self.ui_config.show_idle_overlay),
                            ] {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(label)
                                            .size(type_scale::BODY)
                                            .color(if *flag {
                                                theme.palette.text
                                            } else {
                                                theme.palette.text_secondary
                                            }),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if render_in_use_toggle_pill(ui, theme, *flag) {
                                                *flag = !*flag;
                                            }
                                        },
                                    );
                                });
                                ui.add_space(3.0);
                            }
                            ui.add_space(4.0);
                            ui.separator();
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Daemon Monitoring")
                                        .size(type_scale::BODY)
                                        .color(theme.palette.text),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let label = if self.monitoring_paused {
                                            "Paused"
                                        } else {
                                            "Active"
                                        };
                                        let col = if self.monitoring_paused {
                                            theme.subsystem.temp
                                        } else {
                                            theme.chart.net_down
                                        };
                                        if ui
                                            .add_enabled(
                                                !self.offline,
                                                egui::Button::new(
                                                    egui::RichText::new(label)
                                                        .size(type_scale::MICRO)
                                                        .color(col)
                                                        .strong(),
                                                )
                                                .fill(col.gamma_multiply(0.16))
                                                .stroke(egui::Stroke::new(
                                                    1.0,
                                                    col.gamma_multiply(0.55),
                                                ))
                                                .corner_radius(egui::CornerRadius::same(10)),
                                            )
                                            .on_hover_text(
                                                "Pause or resume daemon sampling & detection (also available in tray menu)",
                                            )
                                            .clicked()
                                        {
                                            let next = !self.monitoring_paused;
                                            self.monitoring_paused = next;
                                            self.background.send(UiCommand::SetMonitoringPaused {
                                                paused: next,
                                            });
                                        }
                                    },
                                );
                            });
                            ui.add_space(6.0);
                            ui.separator();
                            ui.add_space(6.0);
                            let mut upd_on = self.updates_enabled();
                            if ui
                                .checkbox(&mut upd_on, "Notify me when updates are available")
                                .changed()
                            {
                                self.ui_config.check_updates = Some(upd_on);
                                save_ui_config(&self.ui_config);
                            }
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                let checking = self.update_rx.is_some();
                                if ui
                                    .add_enabled(
                                        !checking,
                                        egui::Button::new(if checking {
                                            "Checking…"
                                        } else {
                                            "Check for updates"
                                        }),
                                    )
                                    .clicked()
                                {
                                    self.update_status = Some("Checking GitHub releases…".to_string());
                                    self.update_rx = Some(
                                        crate::updater::check_for_updates_async(ui.ctx().clone()),
                                    );
                                }
                                if let Some(status) = &self.update_status {
                                    ui.label(
                                        egui::RichText::new(status)
                                            .size(type_scale::LABEL)
                                            .color(theme.palette.text_secondary),
                                    );
                                }
                            });
                            ui.label(
                                egui::RichText::new(
                                    "Zero telemetry. GitHub is contacted only when opted in or when you click Check for updates.",
                                )
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary),
                            );
                        });

                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(8.0);
                        ui.label(
                            egui::RichText::new("Layout & Chart Style")
                                .size(type_scale::SECTION)
                                .color(theme.palette.text)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Bento Grid:")
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                            ui.selectable_value(
                                &mut self.ui_config.grid_layout,
                                DashboardGrid::Grid3x2,
                                "3×2",
                            );
                            ui.selectable_value(
                                &mut self.ui_config.grid_layout,
                                DashboardGrid::Grid2x2,
                                "2×2",
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Chart Scale:")
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                            ui.selectable_value(
                                &mut self.ui_config.chart_scale,
                                ChartScale::Full,
                                "Full",
                            );
                            ui.selectable_value(
                                &mut self.ui_config.chart_scale,
                                ChartScale::Zoomed,
                                "Zoomed",
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Chart Color:")
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                            ui.selectable_value(&mut self.ui_config.heat_zones, true, "Heat Zones");
                            ui.selectable_value(
                                &mut self.ui_config.heat_zones,
                                false,
                                "Fixed Series Colours",
                            );
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Network Heat (Mbps):")
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                            for nh in NetHeatThresholds::ALL {
                                ui.selectable_value(&mut self.ui_config.net_heat, nh, nh.label());
                            }
                        });
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Aggregate Rate:")
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                            for rate in SamplingRate::ALL {
                                ui.selectable_value(
                                    &mut self.ui_config.sampling_rate,
                                    rate,
                                    rate.label(),
                                );
                            }
                        });
                    }
                    CustomizeSection::Alerts => {
                        let now_ms = now_unix_ms();
                        let dnd_rem = self.ui_config.notifications.dnd_remaining_ms(now_ms);
                        if let Some(rem) = dnd_rem {
                            let wake_secs = if rem < 60_000 { 1 } else { 15 };
                            ui.ctx().request_repaint_after(Duration::from_secs(wake_secs));
                        }
                        let card_w = ui.available_width().max(180.0);
                        let n = &mut self.ui_config.notifications;

                        // Card 1: Delivery & timed Do Not Disturb snooze
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Delivery & Do Not Disturb")
                                        .size(type_scale::SECTION)
                                        .color(theme.palette.text)
                                        .strong(),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if let Some(rem) = dnd_rem {
                                            egui::Frame::NONE
                                                .fill(theme.subsystem.temp.gamma_multiply(0.18))
                                                .stroke(egui::Stroke::new(
                                                    1.0,
                                                    theme.subsystem.temp.gamma_multiply(0.55),
                                                ))
                                                .corner_radius(egui::CornerRadius::same(10))
                                                .inner_margin(egui::Margin::symmetric(8, 2))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "Snoozed · {} left",
                                                            format_dnd_remaining(rem)
                                                        ))
                                                        .size(type_scale::MICRO)
                                                        .color(theme.subsystem.temp)
                                                        .strong(),
                                                    );
                                                });
                                        }
                                    },
                                );
                            });
                            ui.add_space(4.0);
                            ui.checkbox(&mut n.enabled, "Show in-app alert toasts");
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.label(
                                    egui::RichText::new("Snooze toasts:")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.text_secondary),
                                );
                                let current_rem = n.dnd_remaining_ms(now_ms);
                                let active_preset =
                                    active_dnd_preset(self.dnd_selected_ms, current_rem);
                                if current_rem.is_none() {
                                    self.dnd_selected_ms = None;
                                }
                                for (dur, label) in DND_PRESETS {
                                    let selected = dur == active_preset;
                                    let btn_fill = if selected {
                                        if dur.is_none() {
                                            theme.palette.accent.gamma_multiply(0.24)
                                        } else {
                                            theme.subsystem.temp.gamma_multiply(0.24)
                                        }
                                    } else {
                                        theme.pill_track()
                                    };
                                    let btn_stroke = if selected {
                                        let col = if dur.is_none() {
                                            theme.palette.accent
                                        } else {
                                            theme.subsystem.temp
                                        };
                                        egui::Stroke::new(1.0, col.gamma_multiply(0.65))
                                    } else {
                                        egui::Stroke::NONE
                                    };
                                    let fg = if selected {
                                        theme.palette.text
                                    } else {
                                        theme.palette.text_secondary
                                    };
                                    if ui
                                        .add(
                                            egui::Button::new(
                                                egui::RichText::new(label)
                                                    .size(type_scale::LABEL)
                                                    .color(fg),
                                            )
                                            .fill(btn_fill)
                                            .stroke(btn_stroke)
                                            .corner_radius(egui::CornerRadius::same(8)),
                                        )
                                        .on_hover_text(match dur {
                                            None => "Resume in-app alert toasts immediately",
                                            Some(_) => {
                                                "Pause in-app toasts only; Events keeps recording and daemon rules stay active"
                                            }
                                        })
                                        .clicked()
                                    {
                                        n.set_dnd_duration(dur, now_ms);
                                        self.dnd_selected_ms = dur;
                                    }
                                }
                            });
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(
                                    "Pauses in-app toasts and tray banners only — Events keeps recording and daemon rules stay enabled.",
                                )
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary.gamma_multiply(0.85)),
                            );
                            ui.label(
                                egui::RichText::new(
                                    "Garud displays its own floating desktop popup near the taskbar corner, so alerts appear even when Windows Do Not Disturb is on. Fullscreen games and presentations suppress popups automatically. Fully quitting pauses live popups (events still save to garud.db).",
                                )
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary.gamma_multiply(0.8)),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                let has_tray = self.tray.is_some();
                                if ui
                                    .add_enabled(
                                        has_tray,
                                        egui::Button::new(
                                            egui::RichText::new("Send test banner")
                                                .size(type_scale::LABEL)
                                                .color(theme.palette.text),
                                        )
                                        .fill(theme.palette.accent.gamma_multiply(0.20))
                                        .stroke(egui::Stroke::new(
                                            1.0,
                                            theme.palette.accent.gamma_multiply(0.55),
                                        ))
                                        .corner_radius(egui::CornerRadius::same(
                                            crate::theme::radius::SM as u8,
                                        )),
                                    )
                                    .on_hover_text(
                                        "Show Garud's custom floating desktop alert popup right now (bypasses Windows Do Not Disturb)",
                                    )
                                    .clicked()
                                {
                                    if let Some(tray) = &self.tray {
                                        tray.show_banner(
                                            "Garud: Test alert",
                                            "Floating desktop popup is working — even with Windows Do Not Disturb on.",
                                            garud_tray::BannerSeverity::Info,
                                        );
                                    }
                                }
                                if let Some(status) = self
                                    .tray
                                    .as_ref()
                                    .and_then(|t| t.last_banner_status())
                                {
                                    ui.label(
                                        egui::RichText::new(status)
                                            .size(type_scale::MICRO)
                                            .color(theme.palette.text_secondary),
                                    );
                                } else if !has_tray {
                                    ui.label(
                                        egui::RichText::new("System tray unavailable in this session")
                                            .size(type_scale::MICRO)
                                            .color(theme.subsystem.temp),
                                    );
                                }
                            });
                        });

                        ui.add_space(8.0);

                        // Card 2: Alert categories (with shared event icon badges) & temp thresholds
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.label(
                                egui::RichText::new("Alert categories")
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.add_space(6.0);
                            egui::Grid::new("notif_cat_grid")
                                .num_columns(2)
                                .spacing([20.0, 6.0])
                                .show(ui, |ui| {
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::WebcamAccess,
                                        &mut n.alert_camera,
                                        "Camera access",
                                    );
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::MicrophoneAccess,
                                        &mut n.alert_microphone,
                                        "Microphone access",
                                    );
                                    ui.end_row();
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::LocationAccess,
                                        &mut n.alert_location,
                                        "Location access",
                                    );
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::UnsignedLaunch,
                                        &mut n.alert_unsigned,
                                        "Unsigned apps",
                                    );
                                    ui.end_row();
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::HostsFileEdit,
                                        &mut n.alert_tamper,
                                        "System tamper",
                                    );
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::FirewallBlock,
                                        &mut n.alert_firewall,
                                        "Firewall blocks",
                                    );
                                    ui.end_row();
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::ResourceSpike,
                                        &mut n.alert_spikes,
                                        "Resource spikes",
                                    );
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::NewAppLaunched,
                                        &mut n.alert_new_app_launched,
                                        "New apps (first run)",
                                    );
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::DriverServiceChange,
                                        &mut n.alert_driver_service,
                                        "Drivers / services",
                                    );
                                    ui.end_row();
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::AppLaunchSummary,
                                        &mut n.alert_launches,
                                        "30s launch summaries",
                                    );
                                    ui.checkbox(
                                        &mut n.show_launch_summaries,
                                        "Show 30s launch summaries in Events feed",
                                    );
                                    ui.end_row();
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::NewConnection,
                                        &mut n.alert_new_connection,
                                        "New connections",
                                    );
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::CriticalTemp,
                                        &mut n.alert_critical_temp,
                                        "Critical temps",
                                    );
                                    ui.end_row();
                                    alert_category_toggle(
                                        ui,
                                        theme,
                                        EventKind::AppUpdated,
                                        &mut n.alert_app_updated,
                                        "App updates",
                                    );
                                    ui.end_row();
                                });

                            ui.add_space(8.0);
                            ui.separator();
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Temp thresholds:")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.text_secondary),
                                );
                                ui.label(
                                    egui::RichText::new("CPU / GPU")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.text),
                                );
                                let mut cg = n.cpu_gpu_temp_c;
                                if ui
                                    .add(egui::DragValue::new(&mut cg).range(50..=115).suffix(" °C"))
                                    .changed()
                                {
                                    n.cpu_gpu_temp_c =
                                        clamp_cpu_gpu_temp(f32::from(cg)).round() as u16;
                                }
                                ui.add_space(8.0);
                                ui.label(
                                    egui::RichText::new("Disk")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.text),
                                );
                                let mut dk = n.disk_temp_c;
                                if ui
                                    .add(egui::DragValue::new(&mut dk).range(35..=95).suffix(" °C"))
                                    .changed()
                                {
                                    n.disk_temp_c = clamp_disk_temp(f32::from(dk)).round() as u16;
                                }
                            });
                        });

                        ui.add_space(8.0);

                        // Card 3: Toast layout & auto-dismiss
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.label(
                                egui::RichText::new("Toast behavior")
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Position:")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.text_secondary),
                                );
                                for corner in ToastCorner::ALL {
                                    ui.selectable_value(&mut n.toast_corner, corner, corner.label());
                                }
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Auto-dismiss:")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.text_secondary),
                                );
                                for secs in ToastDurationSec::PRESETS {
                                    ui.selectable_value(
                                        &mut n.toast_duration_sec,
                                        secs,
                                        ToastDurationSec::label(secs),
                                    );
                                }
                            });
                            ui.add_space(2.0);
                            ui.label(
                                egui::RichText::new("Middle-click any toast card to dismiss immediately.")
                                    .size(type_scale::MICRO)
                                    .color(theme.palette.text_secondary.gamma_multiply(0.85)),
                            );
                        });

                        ui.add_space(8.0);

                        // Card 4: Excluded apps (chip list)
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.label(
                                egui::RichText::new("Excluded apps")
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let edit = ui.add(
                                    egui::TextEdit::singleline(&mut self.notif_excl_input)
                                        .hint_text("obs64.exe or full path")
                                        .desired_width((ui.available_width() - 62.0).clamp(120.0, 260.0)),
                                );
                                let enter = edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if (ui.button("Add").clicked() || enter)
                                    && n.add_exclusion(&self.notif_excl_input)
                                {
                                    self.notif_excl_input.clear();
                                }
                            });
                            if n.excluded_apps.is_empty() {
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new("No apps muted yet — use Mute on a toast or add an executable above.")
                                        .size(type_scale::MICRO)
                                        .color(theme.palette.text_secondary.gamma_multiply(0.8)),
                                );
                            } else {
                                ui.add_space(6.0);
                                let mut remove_idx = None;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                                    for (idx, entry) in n.excluded_apps.iter().enumerate() {
                                        egui::Frame::NONE
                                            .fill(theme.pill_track())
                                            .stroke(egui::Stroke::new(
                                                1.0,
                                                theme.palette.tokens.border,
                                            ))
                                            .corner_radius(egui::CornerRadius::same(10))
                                            .inner_margin(egui::Margin::symmetric(8, 3))
                                            .show(ui, |ui| {
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 5.0;
                                                    ui.label(
                                                        egui::RichText::new(entry)
                                                            .monospace()
                                                            .size(type_scale::MICRO)
                                                            .color(theme.palette.text),
                                                    );
                                                    if ui
                                                        .add(
                                                            egui::Button::new(
                                                                egui::RichText::new("×")
                                                                    .size(type_scale::MICRO)
                                                                    .color(theme.palette.text_secondary),
                                                            )
                                                            .fill(egui::Color32::TRANSPARENT)
                                                            .stroke(egui::Stroke::NONE),
                                                        )
                                                        .on_hover_text("Unmute this app")
                                                        .clicked()
                                                    {
                                                        remove_idx = Some(idx);
                                                    }
                                                });
                                            });
                                    }
                                });
                                if let Some(idx) = remove_idx {
                                    n.excluded_apps.remove(idx);
                                }
                            }
                        });

                        ui.add_space(8.0);

                        // Card 5: Excluded publishers (synced to daemon AlertPrefs)
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.label(
                                egui::RichText::new("Excluded publishers")
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let edit = ui.add(
                                    egui::TextEdit::singleline(&mut self.notif_pub_excl_input)
                                        .hint_text("Microsoft Corporation")
                                        .desired_width((ui.available_width() - 62.0).clamp(120.0, 260.0)),
                                );
                                let enter = edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if (ui.button("Add").clicked() || enter)
                                    && n.add_publisher_exclusion(&self.notif_pub_excl_input)
                                {
                                    self.notif_pub_excl_input.clear();
                                }
                            });
                            if !n.excluded_publishers.is_empty() {
                                ui.add_space(6.0);
                                let mut remove_idx = None;
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                                    for (idx, entry) in n.excluded_publishers.iter().enumerate() {
                                        egui::Frame::NONE
                                            .fill(theme.pill_track())
                                            .stroke(egui::Stroke::new(
                                                1.0,
                                                theme.palette.tokens.border,
                                            ))
                                            .corner_radius(egui::CornerRadius::same(10))
                                            .inner_margin(egui::Margin::symmetric(8, 3))
                                            .show(ui, |ui| {
                                                ui.horizontal(|ui| {
                                                    ui.spacing_mut().item_spacing.x = 5.0;
                                                    ui.label(
                                                        egui::RichText::new(entry)
                                                            .size(type_scale::MICRO)
                                                            .color(theme.palette.text),
                                                    );
                                                    if ui
                                                        .add(
                                                            egui::Button::new(
                                                                egui::RichText::new("×")
                                                                    .size(type_scale::MICRO)
                                                                    .color(theme.palette.text_secondary),
                                                            )
                                                            .fill(egui::Color32::TRANSPARENT)
                                                            .stroke(egui::Stroke::NONE),
                                                        )
                                                        .on_hover_text("Unmute publisher")
                                                        .clicked()
                                                    {
                                                        remove_idx = Some(idx);
                                                    }
                                                });
                                            });
                                    }
                                });
                                if let Some(idx) = remove_idx {
                                    n.excluded_publishers.remove(idx);
                                }
                            }
                        });

                        ui.add_space(8.0);

                        // Card 6: Per-rule Disable Detection (AutoRule::disable_detection)
                        let mut rule_update: Option<core_ipc::AutoRule> = None;
                        alerts_section_card(ui, theme, card_w, |ui| {
                            ui.label(
                                egui::RichText::new("Per-Rule Disable Detection")
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.add_space(4.0);
                            if self.auto_rules.is_empty() {
                                ui.label(
                                    egui::RichText::new("No auto-rules yet. Add an executable below to silence daemon detection for it.")
                                        .size(type_scale::MICRO)
                                        .color(theme.palette.text_secondary),
                                );
                            } else {
                                for rule in &self.auto_rules {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(&rule.exe)
                                                .monospace()
                                                .size(type_scale::LABEL)
                                                .color(theme.palette.text),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                let lbl = if rule.disable_detection {
                                                    "Detection Off"
                                                } else {
                                                    "Detection On"
                                                };
                                                let col = if rule.disable_detection {
                                                    theme.subsystem.temp
                                                } else {
                                                    theme.chart.net_down
                                                };
                                                if ui
                                                    .add(
                                                        egui::Button::new(
                                                            egui::RichText::new(lbl)
                                                                .size(type_scale::MICRO)
                                                                .color(col),
                                                        )
                                                        .fill(col.gamma_multiply(0.14))
                                                        .stroke(egui::Stroke::NONE)
                                                        .corner_radius(egui::CornerRadius::same(8)),
                                                    )
                                                    .clicked()
                                                {
                                                    let mut next = rule.clone();
                                                    next.disable_detection = !next.disable_detection;
                                                    if next.has_effect() {
                                                        rule_update = Some(next);
                                                    }
                                                }
                                            },
                                        );
                                    });
                                }
                            }
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.detect_rule_exe_input)
                                        .hint_text("tool.exe")
                                        .desired_width(160.0),
                                );
                                if ui
                                    .add_enabled(
                                        !self.offline && !self.detect_rule_exe_input.trim().is_empty(),
                                        egui::Button::new("Disable Detection"),
                                    )
                                    .clicked()
                                {
                                    let exe = self.detect_rule_exe_input.trim().to_string();
                                    let id = format!(
                                        "nodetect_{}",
                                        exe.to_ascii_lowercase().replace('.', "_")
                                    );
                                    rule_update = Some(core_ipc::AutoRule {
                                        id,
                                        exe,
                                        disable_detection: true,
                                        enabled: true,
                                        ..Default::default()
                                    });
                                    self.detect_rule_exe_input.clear();
                                }
                            });
                        });
                        if let Some(rule) = rule_update {
                            self.background.send(UiCommand::SetAutoRule(Box::new(rule)));
                        }

                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(
                                "Timed DND, categories & exclusions sync with daemon (data\\alerts.toml & garud-ui.json)",
                            )
                            .size(type_scale::MICRO)
                            .color(theme.palette.text_secondary.gamma_multiply(0.8)),
                        );
                    }
                    CustomizeSection::Tray => {
                        let active_metrics = &self.ui_config.tray_metrics;
                        let is_enabled = |m: garud_tray::TrayMetric| -> bool {
                            active_metrics.iter().any(|id| id == m.id_str())
                        };
                        let toggle_metric = |cfg: &mut UiConfig, m: garud_tray::TrayMetric| {
                            let id = m.id_str();
                            if let Some(pos) = cfg.tray_metrics.iter().position(|x| x == id) {
                                // Keep at least one tray icon enabled so menu & restore remain reachable.
                                if cfg.tray_metrics.len() > 1 {
                                    cfg.tray_metrics.remove(pos);
                                }
                            } else {
                                cfg.tray_metrics.push(id.to_string());
                            }
                            cfg.tray_metric = cfg
                                .tray_metrics
                                .first()
                                .cloned()
                                .unwrap_or_else(|| "eagle".to_string());
                            save_ui_config(cfg);
                        };
                        let tray_state = self.build_tray_state();
                        ui.label(
                            egui::RichText::new("System Tray Icons")
                                .size(type_scale::SECTION)
                                .color(theme.palette.text)
                                .strong(),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new(
                                "Enable one or more independent taskbar icons. Click any metric icon to jump straight to its Monitor tab; right-click any icon for the Garud menu. Hotkeys: Win+Ctrl+G summon · Win+Ctrl+A show/hide · Win+Alt+P pin.",
                            )
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                        );
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new(
                                "Note: Windows 11 places newly added tray icons in the ^ overflow menu until you pin them in Taskbar settings.",
                            )
                            .size(type_scale::MICRO)
                            .color(theme.palette.text_secondary.gamma_multiply(0.85)),
                        );
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Icon style:")
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text_secondary),
                            );
                            for (style, lbl) in [
                                (garud_tray::TrayIconStyle::HeatBar, "Heat Bar"),
                                (garud_tray::TrayIconStyle::Mono, "Mono"),
                                (garud_tray::TrayIconStyle::Accent, "Custom Color"),
                            ] {
                                if ui
                                    .selectable_label(
                                        self.ui_config.tray_icon_style == style.id_str(),
                                        lbl,
                                    )
                                    .clicked()
                                {
                                    self.ui_config.tray_icon_style = style.id_str().to_string();
                                }
                            }
                            ui.add_space(8.0);
                            let edit = ui.add(
                                egui::TextEdit::singleline(&mut self.tray_color_input)
                                    .hint_text("#38BDF8")
                                    .desired_width(82.0),
                            );
                            if (ui.button("Apply").clicked()
                                || (edit.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter))))
                                && parse_hex_color(&self.tray_color_input).is_some()
                            {
                                let hex = self.tray_color_input.trim().to_ascii_uppercase();
                                self.ui_config.tray_icon_color_hex = Some(hex.clone());
                                self.ui_config.tray_icon_style =
                                    garud_tray::TrayIconStyle::Accent.id_str().to_string();
                                self.tray_color_input = hex;
                            }
                            if ui.button("Reset").clicked() {
                                self.ui_config.tray_icon_color_hex = None;
                                self.ui_config.tray_icon_style =
                                    garud_tray::TrayIconStyle::HeatBar.id_str().to_string();
                                self.tray_color_input.clear();
                            }
                        });
                        ui.add_space(8.0);

                        // Default Eagle logo selector card.
                        let eagle_in_use = is_enabled(garud_tray::TrayMetric::Eagle);
                        let eagle_resp = egui::Frame::NONE
                            .fill(theme.palette.tokens.elevated)
                            .stroke(egui::Stroke::new(
                                1.0,
                                if eagle_in_use {
                                    theme.palette.accent.gamma_multiply(0.75)
                                } else {
                                    theme.palette.tokens.border
                                },
                            ))
                            .corner_radius(egui::CornerRadius::same(8))
                            .inner_margin(egui::Margin::symmetric(12, 8))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    crate::branding::render_brand_mark(ui, theme, 28.0);
                                    ui.add_space(6.0);
                                    ui.vertical(|ui| {
                                        ui.label(
                                            egui::RichText::new("Garud Eagle Logo (Default)")
                                                .size(type_scale::BODY)
                                                .color(theme.palette.text)
                                                .strong(),
                                        );
                                        ui.label(
                                            egui::RichText::new(if self.ui_config.tray_mini_gauge {
                                                "Showing dual-bar CPU/RAM mini-gauge"
                                            } else {
                                                "Standard monochrome/color eagle icon"
                                            })
                                            .size(type_scale::MICRO)
                                            .color(theme.palette.text_secondary),
                                        );
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            render_in_use_pill(ui, theme, eagle_in_use);
                                        },
                                    );
                                });
                            });
                        if eagle_resp
                            .response
                            .interact(egui::Sense::click())
                            .clicked()
                        {
                            toggle_metric(&mut self.ui_config, garud_tray::TrayMetric::Eagle);
                        }

                        ui.add_space(8.0);
                        let os_icon_px = garud_tray::os_tray_icon_size();
                        ui.label(
                            egui::RichText::new(format!(
                                "Live Metric Icons ({os_icon_px}×{os_icon_px} OS tray)"
                            ))
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary)
                                .strong(),
                        );
                        ui.add_space(6.0);

                        let gap = 8.0;
                        let avail_w = ui.available_width().max(180.0);
                        let cols = if avail_w >= 860.0 {
                            5
                        } else if avail_w >= 540.0 {
                            3
                        } else {
                            2
                        };
                        let card_w = ((avail_w - gap * (cols - 1) as f32) / cols as f32)
                            .floor()
                            .clamp(120.0, 220.0);
                        let card_inner_w = (card_w - 20.0).max(90.0);

                        for chunk in garud_tray::TrayMetric::ALL_METRICS.chunks(cols) {
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing = egui::vec2(gap, 0.0);
                                for &metric in chunk {
                                    let in_use = self
                                        .ui_config
                                        .tray_metrics
                                        .iter()
                                        .any(|id| id == metric.id_str());
                                    let spec = garud_tray::styled_metric_spec(&tray_state, metric);
                                    let cache_key = format!(
                                        "{}|{:.2}|{:?}|{:?}",
                                        spec.text, spec.bar_frac, spec.rgb, spec.net_arrow_down
                                    );
                                    let slot = metric as u8;
                                    let need_upload = self
                                        .tray_preview_textures
                                        .get(&slot)
                                        .is_none_or(|(k, _)| k != &cache_key);
                                    if need_upload {
                                        const PREVIEW_SZ: usize = 64;
                                        let rgba = garud_tray::render_metric_icon_rgba_preview_sized(
                                            &spec, PREVIEW_SZ,
                                        );
                                        let img = egui::ColorImage::from_rgba_unmultiplied(
                                            [PREVIEW_SZ, PREVIEW_SZ],
                                            &rgba,
                                        );
                                        let tex = ui.ctx().load_texture(
                                            format!("tray_preview_{slot}"),
                                            img,
                                            egui::TextureOptions::LINEAR,
                                        );
                                        self.tray_preview_textures.insert(slot, (cache_key, tex));
                                    }
                                    let tex_id = self
                                        .tray_preview_textures
                                        .get(&slot)
                                        .map(|(_, t)| t.id());

                                    let resp = ui
                                        .allocate_ui_with_layout(
                                            egui::vec2(card_w, 64.0),
                                            egui::Layout::top_down(egui::Align::Min),
                                            |ui| {
                                                ui.set_min_size(egui::vec2(card_w, 64.0));
                                                ui.set_max_size(egui::vec2(card_w, 64.0));
                                                egui::Frame::NONE
                                                    .fill(theme.palette.tokens.elevated)
                                                    .stroke(egui::Stroke::new(
                                                        1.0,
                                                        if in_use {
                                                            theme.palette.accent.gamma_multiply(0.8)
                                                        } else {
                                                            theme.palette.tokens.border
                                                        },
                                                    ))
                                                    .corner_radius(egui::CornerRadius::same(8))
                                                    .inner_margin(egui::Margin::symmetric(9, 8))
                                                    .show(ui, |ui| {
                                                        ui.set_min_size(egui::vec2(card_inner_w, 46.0));
                                                        ui.set_max_size(egui::vec2(card_inner_w, 46.0));
                                                        ui.horizontal(|ui| {
                                                            if let Some(tid) = tex_id {
                                                                ui.image((tid, egui::vec2(32.0, 32.0)));
                                                            }
                                                            ui.add_space(4.0);
                                                            ui.vertical(|ui| {
                                                                ui.spacing_mut().item_spacing.y = 3.0;
                                                                ui.add(
                                                                    egui::Label::new(
                                                                        egui::RichText::new(metric.label())
                                                                            .size(type_scale::LABEL)
                                                                            .color(theme.palette.text)
                                                                            .strong(),
                                                                    )
                                                                    .truncate(),
                                                                );
                                                                render_in_use_pill(ui, theme, in_use);
                                                            });
                                                        });
                                                    })
                                            },
                                        )
                                        .inner
                                        .response
                                        .interact(egui::Sense::click())
                                        .on_hover_text(format!("Toggle {} tray icon", metric.label()));
                                    if resp.clicked() {
                                        let id = metric.id_str();
                                        if let Some(pos) = self.ui_config.tray_metrics.iter().position(|x| x == id) {
                                            if self.ui_config.tray_metrics.len() > 1 {
                                                self.ui_config.tray_metrics.remove(pos);
                                            }
                                        } else {
                                            self.ui_config.tray_metrics.push(id.to_string());
                                        }
                                        self.ui_config.tray_metric = self
                                            .ui_config
                                            .tray_metrics
                                            .first()
                                            .cloned()
                                            .unwrap_or_else(|| "eagle".to_string());
                                        save_ui_config(&self.ui_config);
                                    }
                                }
                            });
                            ui.add_space(gap);
                        }

                        ui.add_space(4.0);
                        ui.checkbox(
                            &mut self.ui_config.tray_mini_gauge,
                            "Use dual-bar CPU/RAM mini-gauge when Eagle logo is selected",
                        );
                        ui.add_space(8.0);
                        ui.separator();
                        ui.add_space(6.0);
                        let status = if self.offline {
                            "Offline (daemon not running)"
                        } else if self.passive_bypass {
                            "Passive Bypass (Left Shift held at daemon startup)"
                        } else if self.enforcement_enabled {
                            "Firewall enforcement ON"
                        } else {
                            "Firewall enforcement OFF (monitoring continues)"
                        };
                        ui.label(
                            egui::RichText::new(format!("Protection status: {status}"))
                                .size(type_scale::BODY)
                                .color(theme.palette.text),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            egui::RichText::new("Garud v0.1.0-beta.1 · Driver-free local monitor & per-app firewall")
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary),
                        );
                    }
                });
        });
        theme.paint_card_highlight(ui.painter(), resp.response.rect);

        if self.ui_config != prev_cfg {
            save_ui_config(&self.ui_config);
        }
        if self.ui_config.notifications != prev_notif
            && !self.offline
            && self.ui_config.notifications.to_daemon_prefs() != prev_notif.to_daemon_prefs()
        {
            self.alert_prefs_synced = true;
            self.background.send(UiCommand::SetAlertPrefs(
                self.ui_config.notifications.to_daemon_prefs(),
            ));
        }
    }

    fn ingest_event_toasts(&mut self, events: &[EventPin]) {
        if !self.events_seeded {
            for pin in events {
                self.seen_event_keys.insert(event_dedupe_key(pin));
            }
            self.events_seeded = true;
            return;
        }
        let dnd_active = self.ui_config.notifications.is_dnd_active_at(now_unix_ms());
        let cleared_before = self.ui_config.events_cleared_before_ms;
        for pin in events {
            let key = event_dedupe_key(pin);
            if !self.seen_event_keys.insert(key) {
                continue;
            }
            if cleared_before.is_some_and(|cut| pin.timestamp_ms <= cut) {
                continue;
            }
            if self.shell_tab != ShellTab::Events {
                self.unread_events = self.unread_events.saturating_add(1);
            }
            if dnd_active {
                continue;
            }
            if !self
                .ui_config
                .notifications
                .should_notify(pin.kind, &pin.subject)
            {
                continue;
            }
            let title = event_toast_title(pin.kind);
            if let Some(tray) = &self.tray {
                let severity = match pin.kind {
                    EventKind::CriticalTemp | EventKind::FirewallBlock => {
                        garud_tray::BannerSeverity::Error
                    }
                    EventKind::UnsignedLaunch
                    | EventKind::WebcamAccess
                    | EventKind::MicrophoneAccess
                    | EventKind::LocationAccess
                    | EventKind::HostsFileEdit
                    | EventKind::StartupEntryEdit
                    | EventKind::BrowserExtensionChange
                    | EventKind::DriverServiceChange => garud_tray::BannerSeverity::Warning,
                    _ => garud_tray::BannerSeverity::Info,
                };
                let body = if pin.detail.trim().is_empty() {
                    pin.subject.as_str()
                } else {
                    pin.detail.as_str()
                };
                tray.show_banner(&format!("Garud: {title}"), body, severity);
            }
            let id = self.next_toast_id;
            self.next_toast_id = self.next_toast_id.wrapping_add(1);
            self.active_toasts.push(AlertToast {
                id,
                kind: pin.kind,
                title,
                subject: pin.subject.clone(),
                detail: pin.detail.clone(),
                created_at: Instant::now(),
            });
        }
        if self.active_toasts.len() > MAX_VISIBLE_TOASTS {
            let drop_n = self.active_toasts.len() - MAX_VISIBLE_TOASTS;
            self.active_toasts.drain(..drop_n);
        }
        if self.seen_event_keys.len() > 2048 {
            self.seen_event_keys.clear();
            for pin in events {
                self.seen_event_keys.insert(event_dedupe_key(pin));
            }
        }
    }

    fn resolve_toast_process<'a>(
        processes: &'a [ProcessRecord],
        kind: EventKind,
        subject: &str,
        detail: &str,
    ) -> Option<&'a ProcessRecord> {
        let pid_hint = if kind == EventKind::NewConnection {
            parse_endpoint_from_detail(detail).map(|(pid, _, _)| pid)
        } else {
            None
        };
        pid_hint
            .filter(|&pid| pid != 0)
            .and_then(|pid| processes.iter().find(|p| p.pid == pid))
            .or_else(|| {
                let subj = subject.trim();
                if subj.is_empty() {
                    return None;
                }
                processes.iter().find(|p| {
                    let pname = exe_basename(&p.image_path);
                    pname.eq_ignore_ascii_case(subj) || p.image_path.eq_ignore_ascii_case(subj)
                })
            })
    }

    fn render_toasts(&mut self, ctx: &egui::Context, theme: &Theme) {
        let dur_sec = self.ui_config.notifications.toast_duration_sec;
        let armed_id = self.toast_armed_action.map(|(id, _)| id);
        if dur_sec > 0 {
            let limit = Duration::from_secs(u64::from(dur_sec));
            self.active_toasts
                .retain(|t| Some(t.id) == armed_id || t.created_at.elapsed() < limit);
            if let Some(soonest) = self
                .active_toasts
                .iter()
                .filter(|t| Some(t.id) != armed_id)
                .map(|t| limit.saturating_sub(t.created_at.elapsed()))
                .min()
            {
                ctx.request_repaint_after(soonest.max(Duration::from_millis(120)));
            }
        }
        if let Some((aid, _)) = self.toast_armed_action {
            if !self.active_toasts.iter().any(|t| t.id == aid) {
                self.toast_armed_action = None;
            }
        }
        if self.active_toasts.is_empty() {
            return;
        }

        let (align, offset) = match self.ui_config.notifications.toast_corner {
            ToastCorner::TopLeft => (egui::Align2::LEFT_TOP, egui::vec2(14.0, 52.0)),
            ToastCorner::TopRight => (egui::Align2::RIGHT_TOP, egui::vec2(-14.0, 52.0)),
            ToastCorner::BottomLeft => (egui::Align2::LEFT_BOTTOM, egui::vec2(14.0, -14.0)),
            ToastCorner::BottomRight => (egui::Align2::RIGHT_BOTTOM, egui::vec2(-14.0, -14.0)),
        };

        let mut dismiss_id: Option<u64> = None;
        let mut mute_subject: Option<(u64, String)> = None;
        let mut details_target: Option<(u64, EventKind, String, String)> = None;
        let mut block_conn: Option<(u64, u32, String, String, u16)> = None;
        let mut kill_target: Option<(u64, u32, String)> = None;
        let mut disable_target: Option<(u64, String)> = None;
        let mut next_armed: Option<(u64, ToastDangerAction)> = self.toast_armed_action;
        let middle_click_pos = ctx.input(|i| {
            if i.pointer.button_clicked(egui::PointerButton::Middle) {
                i.pointer.interact_pos().or_else(|| i.pointer.hover_pos())
            } else {
                None
            }
        });
        let can_enforce = !self.offline && !self.passive_bypass;

        egui::Area::new(egui::Id::unique("garud_alert_toasts"))
            .order(egui::Order::Foreground)
            .anchor(align, offset)
            .show(ctx, |ui| {
                ui.set_max_width(344.0);
                for toast in &self.active_toasts {
                    let badge = crate::icons::event_badge(theme, toast.kind);
                    let matched_proc = Self::resolve_toast_process(
                        &self.processes,
                        toast.kind,
                        &toast.subject,
                        &toast.detail,
                    );
                    let proc_path = matched_proc.map(|p| p.image_path.as_str()).unwrap_or("");
                    let app_label = if !toast.subject.trim().is_empty() {
                        exe_basename(&toast.subject)
                    } else if let Some(p) = matched_proc {
                        exe_basename(&p.image_path)
                    } else {
                        ""
                    };
                    let is_protected = matched_proc.is_some_and(|p| p.is_protected())
                        || core_ipc::is_protected_process(&toast.subject);
                    let show_details = !toast.subject.trim().is_empty()
                        && !matches!(toast.kind, EventKind::CriticalTemp | EventKind::ManualPin);
                    let show_mute = !toast.subject.trim().is_empty();
                    let conn_ep = if toast.kind == EventKind::NewConnection {
                        parse_endpoint_from_detail(&toast.detail)
                    } else {
                        None
                    };
                    let show_kill = show_details
                        && !is_protected
                        && matched_proc.is_some_and(|p| p.pid != 0);
                    let show_disable = toast_supports_disable(toast.kind)
                        && !is_protected
                        && !app_label.is_empty();

                    let frame_resp = egui::Frame::NONE
                        .fill(theme.palette.tokens.elevated)
                        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                        .corner_radius(theme.palette.tokens.radius)
                        .inner_margin(egui::Margin {
                            left: 14,
                            right: 10,
                            top: 9,
                            bottom: 9,
                        })
                        .show(ui, |ui| {
                            ui.set_width(318.0);
                            // Header: shared event icon badge + app icon + title/app + close ×
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 7.0;
                                let (ev_r, _) = ui.allocate_exact_size(
                                    egui::vec2(20.0, 20.0),
                                    egui::Sense::hover(),
                                );
                                crate::icons::paint_event_marker(
                                    ui.painter(),
                                    ev_r.center(),
                                    9.0,
                                    theme,
                                    toast.kind,
                                );
                                if !app_label.is_empty() && show_details {
                                    crate::process_table::paint_app_badge_sized(
                                        ui,
                                        theme,
                                        &self.table_state.icon_textures,
                                        proc_path,
                                        app_label,
                                        false,
                                        20.0,
                                    );
                                }
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 0.0;
                                    ui.label(
                                        egui::RichText::new(toast.title)
                                            .size(type_scale::BODY)
                                            .color(theme.palette.text)
                                            .strong(),
                                    );
                                    if !app_label.is_empty() {
                                        let sub = if let Some(p) = matched_proc {
                                            format!("{app_label} · PID {}", p.pid)
                                        } else {
                                            app_label.to_string()
                                        };
                                        ui.add(
                                            egui::Label::new(
                                                egui::RichText::new(sub)
                                                    .monospace()
                                                    .size(type_scale::MICRO)
                                                    .color(theme.palette.text_secondary),
                                            )
                                            .truncate(),
                                        );
                                    }
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::TOP),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("×")
                                                        .size(type_scale::BODY)
                                                        .color(theme.palette.text_secondary),
                                                )
                                                .fill(egui::Color32::TRANSPARENT)
                                                .stroke(egui::Stroke::NONE),
                                            )
                                            .on_hover_text("Dismiss (or middle-click card)")
                                            .clicked()
                                        {
                                            dismiss_id = Some(toast.id);
                                        }
                                    },
                                );
                            });

                            let body = if !toast.detail.trim().is_empty() {
                                toast.detail.as_str()
                            } else {
                                toast.subject.as_str()
                            };
                            if !body.is_empty() {
                                ui.add_space(4.0);
                                ui.add(
                                    egui::Label::new(
                                        egui::RichText::new(body)
                                            .size(type_scale::MICRO)
                                            .color(theme.palette.text_secondary),
                                    )
                                    .wrap(),
                                );
                            }

                            if show_details
                                || conn_ep.is_some()
                                || show_kill
                                || show_disable
                                || show_mute
                            {
                                ui.add_space(6.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.spacing_mut().item_spacing = egui::vec2(5.0, 4.0);
                                    if show_details
                                        && ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("See Details")
                                                        .size(type_scale::MICRO)
                                                        .color(theme.palette.accent),
                                                )
                                                .fill(theme.palette.accent.gamma_multiply(0.14))
                                                .stroke(egui::Stroke::NONE)
                                                .corner_radius(egui::CornerRadius::same(5)),
                                            )
                                            .on_hover_text(
                                                "Open Inspector for this app (or Events if exited)",
                                            )
                                            .clicked()
                                    {
                                        details_target = Some((
                                            toast.id,
                                            toast.kind,
                                            toast.subject.clone(),
                                            toast.detail.clone(),
                                        ));
                                    }
                                    if let Some((pid, ip, port)) = conn_ep {
                                        if ui
                                            .add_enabled(
                                                !self.offline,
                                                egui::Button::new(
                                                    egui::RichText::new("Block")
                                                        .size(type_scale::MICRO)
                                                        .color(theme.palette.danger),
                                                )
                                                .fill(theme.palette.danger.gamma_multiply(0.14))
                                                .stroke(egui::Stroke::NONE)
                                                .corner_radius(egui::CornerRadius::same(5)),
                                            )
                                            .on_hover_text(format!(
                                                "Block remote IP {ip} for this app"
                                            ))
                                            .clicked()
                                        {
                                            block_conn = Some((
                                                toast.id,
                                                pid,
                                                toast.subject.clone(),
                                                ip,
                                                port,
                                            ));
                                        }
                                    }
                                    if show_kill {
                                        if let Some(p) = matched_proc {
                                            let armed = next_armed
                                                == Some((toast.id, ToastDangerAction::Kill));
                                            let lbl = if armed { "Confirm Kill?" } else { "Kill" };
                                            if ui
                                                .add_enabled(
                                                    can_enforce,
                                                    egui::Button::new(
                                                        egui::RichText::new(lbl)
                                                            .size(type_scale::MICRO)
                                                            .color(if armed {
                                                                theme.palette.text
                                                            } else {
                                                                theme.palette.danger
                                                            }),
                                                    )
                                                    .fill(theme.palette.danger.gamma_multiply(
                                                        if armed { 0.42 } else { 0.12 },
                                                    ))
                                                    .stroke(egui::Stroke::NONE)
                                                    .corner_radius(egui::CornerRadius::same(5)),
                                                )
                                                .on_hover_text(if armed {
                                                    "Click again to end this process"
                                                } else {
                                                    "End this running process (two-click confirm)"
                                                })
                                                .clicked()
                                            {
                                                if armed {
                                                    kill_target = Some((
                                                        toast.id,
                                                        p.pid,
                                                        app_label.to_string(),
                                                    ));
                                                    next_armed = None;
                                                } else {
                                                    next_armed =
                                                        Some((toast.id, ToastDangerAction::Kill));
                                                }
                                            }
                                        }
                                    }
                                    if show_disable {
                                        let armed = next_armed
                                            == Some((toast.id, ToastDangerAction::Disable));
                                        let lbl = if armed {
                                            "Confirm Disable?"
                                        } else {
                                            "Disable"
                                        };
                                        if ui
                                            .add_enabled(
                                                can_enforce,
                                                egui::Button::new(
                                                    egui::RichText::new(lbl)
                                                        .size(type_scale::MICRO)
                                                        .color(if armed {
                                                            theme.palette.text
                                                        } else {
                                                            theme.chart.med_a
                                                        }),
                                                )
                                                .fill(theme.chart.med_a.gamma_multiply(
                                                    if armed { 0.36 } else { 0.12 },
                                                ))
                                                .stroke(egui::Stroke::NONE)
                                                .corner_radius(egui::CornerRadius::same(5)),
                                            )
                                            .on_hover_text(if armed {
                                                "Click again to block this app from launching"
                                            } else {
                                                "Block future launches of this app (two-click confirm)"
                                            })
                                            .clicked()
                                        {
                                            if armed {
                                                disable_target =
                                                    Some((toast.id, app_label.to_string()));
                                                next_armed = None;
                                            } else {
                                                next_armed =
                                                    Some((toast.id, ToastDangerAction::Disable));
                                            }
                                        }
                                    }
                                    if show_mute
                                        && ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new("Mute")
                                                        .size(type_scale::MICRO)
                                                        .color(theme.palette.text_secondary),
                                                )
                                                .fill(theme.pill_track())
                                                .stroke(egui::Stroke::NONE)
                                                .corner_radius(egui::CornerRadius::same(5)),
                                            )
                                            .on_hover_text("Mute future alerts for this app")
                                            .clicked()
                                    {
                                        mute_subject =
                                            Some((toast.id, exe_basename(&toast.subject).to_string()));
                                    }
                                });
                            }
                        });

                    // Left colored accent stripe + bottom auto-dismiss progress hairline
                    let rect = frame_resp.response.rect;
                    let painter = ui.painter();
                    let stripe = egui::Rect::from_min_max(
                        egui::pos2(rect.min.x + 1.0, rect.min.y + 4.0),
                        egui::pos2(rect.min.x + 4.0, rect.max.y - 4.0),
                    );
                    painter.rect_filled(stripe, egui::CornerRadius::same(2), badge.color);

                    if dur_sec > 0 {
                        let frac = if Some(toast.id) == armed_id {
                            1.0
                        } else {
                            (1.0 - toast.created_at.elapsed().as_secs_f32() / f32::from(dur_sec))
                                .clamp(0.0, 1.0)
                        };
                        let bar_w = (rect.width() - 12.0).max(0.0) * frac;
                        if bar_w > 1.0 {
                            let bar = egui::Rect::from_min_size(
                                egui::pos2(rect.min.x + 6.0, rect.max.y - 2.5),
                                egui::vec2(bar_w, 2.0),
                            );
                            painter.rect_filled(
                                bar,
                                egui::CornerRadius::same(1),
                                badge.color.gamma_multiply(0.55),
                            );
                        }
                    }

                    if middle_click_pos.is_some_and(|pos| rect.contains(pos)) {
                        dismiss_id = Some(toast.id);
                    }
                    ui.add_space(6.0);
                }
            });

        self.toast_armed_action = next_armed;
        if let Some(id) = dismiss_id {
            if self.toast_armed_action.is_some_and(|(aid, _)| aid == id) {
                self.toast_armed_action = None;
            }
            self.active_toasts.retain(|t| t.id != id);
        }
        if let Some((id, name)) = mute_subject {
            self.mute_app_alerts(&name);
            self.active_toasts.retain(|t| t.id != id);
        }
        if let Some((id, pid, name)) = kill_target {
            self.background.send(UiCommand::KillProcess { pid });
            self.action_feedback = Some((format!("Ending {name} (PID {pid})…"), false));
            self.active_toasts.retain(|t| t.id != id);
        }
        if let Some((id, image_name)) = disable_target {
            self.background.send(UiCommand::DisableApp {
                image_name: image_name.clone(),
            });
            self.action_feedback = Some((format!("Disabling launches for {image_name}…"), false));
            self.active_toasts.retain(|t| t.id != id);
        }
        if let Some((id, kind, subject, detail)) = details_target {
            let matched = Self::resolve_toast_process(&self.processes, kind, &subject, &detail)
                .map(|p| (p.pid, p.start_time_ms));
            if let Some(key) = matched {
                self.select_process_key(key);
            } else {
                self.shell_tab = ShellTab::Events;
                self.unread_events = 0;
                self.action_feedback = Some((
                    format!("{subject} is no longer running — showing Events"),
                    false,
                ));
            }
            self.active_toasts.retain(|t| t.id != id);
        }
        if let Some((id, pid, subject, ip, port)) = block_conn {
            let app_path = self
                .processes
                .iter()
                .find(|p| p.pid == pid && pid != 0 && !p.image_path.trim().is_empty())
                .or_else(|| {
                    self.processes.iter().find(|p| {
                        let pname = p.image_path.rsplit(['\\', '/']).next().unwrap_or("");
                        !subject.is_empty() && pname.eq_ignore_ascii_case(&subject)
                    })
                })
                .map(|p| p.image_path.clone());
            if let Some(path) = app_path {
                let target = RuleTarget::Ip(ip.clone());
                let rule = if let Some(existing) = matching_rule(&self.rules, &path) {
                    let mut next = existing.clone();
                    next.enabled = true;
                    next.mode = FirewallMode::BlockRemoteEndpoint;
                    if !next.blocked.contains(&target) {
                        next.blocked.push(target);
                    }
                    next
                } else {
                    AppRule {
                        id: rule_id_for_path(&path),
                        app_path: path.clone(),
                        publisher: None,
                        mode: FirewallMode::BlockRemoteEndpoint,
                        blocked: vec![target],
                        enabled: true,
                        match_publisher: false,
                    }
                };
                self.background.send(UiCommand::SetAppRule(Box::new(rule)));
                self.action_feedback = Some((
                    format!("Blocking {ip}:{port} for {subject}…"),
                    false,
                ));
            } else {
                self.action_feedback = Some((
                    format!("Could not locate executable path for {subject} (PID {pid})"),
                    true,
                ));
            }
            self.active_toasts.retain(|t| t.id != id);
        }
    }

    fn open_pin_modal(&mut self) {
        let ts = self
            .chart_frozen_ms
            .or_else(|| self.snapshot.as_ref().map(|s| s.timestamp_ms))
            .unwrap_or(0);
        if ts <= 0 {
            return;
        }
        self.pin_modal_ts_ms = ts;
        self.pin_modal_note.clear();
        self.pin_modal_open = true;
        self.pin_modal_focus = true;
    }

    fn render_pin_modal(&mut self, ctx: &egui::Context, theme: &Theme) {
        if !self.pin_modal_open {
            return;
        }
        let mut close_modal = false;
        let mut submit = false;
        let ts_label = crate::lanes::format_local_clock(self.pin_modal_ts_ms as f64 / 1000.0, true);

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            close_modal = true;
        }

        egui::Window::new("Add Timeline Pin")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, -40.0))
            .order(egui::Order::Foreground)
            .frame(
                egui::Frame::NONE
                    .fill(theme.palette.tokens.elevated)
                    .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                    .corner_radius(theme.palette.tokens.radius)
                    .inner_margin(egui::Margin::same(14)),
            )
            .show(ctx, |ui| {
                ui.set_min_width(300.0);
                ui.label(
                    egui::RichText::new(format!("Pin timestamp: {ts_label}"))
                        .size(12.0)
                        .color(theme.palette.text_secondary),
                );
                ui.add_space(6.0);
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.pin_modal_note)
                        .hint_text("Short note (e.g. Started build)…")
                        .char_limit(core_ipc::MAX_MANUAL_PIN_NOTE_LEN)
                        .desired_width(290.0),
                );
                if self.pin_modal_focus {
                    resp.request_focus();
                    self.pin_modal_focus = false;
                }
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = true;
                }
                ui.add_space(8.0);
                let count = self.pin_modal_note.chars().count();
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(format!("{count}/{}", core_ipc::MAX_MANUAL_PIN_NOTE_LEN))
                            .size(11.0)
                            .color(theme.palette.text_secondary),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let can_save = !self.pin_modal_note.trim().is_empty() && !self.offline;
                        if ui
                            .add_enabled(
                                can_save,
                                egui::Button::new(
                                    egui::RichText::new("Save Pin").color(theme.palette.text),
                                )
                                .fill(theme.palette.accent.gamma_multiply(0.28))
                                .corner_radius(egui::CornerRadius::same(8)),
                            )
                            .clicked()
                        {
                            submit = true;
                        }
                        if ui
                            .add(
                                egui::Button::new("Cancel")
                                    .fill(theme.pill_track())
                                    .corner_radius(egui::CornerRadius::same(8)),
                            )
                            .clicked()
                        {
                            close_modal = true;
                        }
                    });
                });
            });

        if submit {
            let note = self.pin_modal_note.trim().to_string();
            if !note.is_empty() && !self.offline {
                self.background.send(UiCommand::CreateManualPin {
                    timestamp_ms: self.pin_modal_ts_ms,
                    note,
                });
                close_modal = true;
            }
        }
        if close_modal {
            self.pin_modal_open = false;
            self.pin_modal_note.clear();
            self.pin_modal_focus = false;
        }
    }

    fn sync_process_history(&mut self) {
        let Some(frozen_ms) = self.chart_frozen_ms else {
            if self.historical_query_key.is_some() {
                self.historical_query_key = None;
                self.historical_processes.clear();
            }
            return;
        };
        if self.offline {
            return;
        }
        // Query a tight bucket around the exact paused timestamp (±2s) instead
        // of the entire visible chart range so exited rows from 15m/1h ago never
        // balloon the paused table to 1700+ entries.
        let from_ms = frozen_ms.saturating_sub(2_000);
        let to_ms = frozen_ms.saturating_add(1_000);
        let key = (from_ms, to_ms);
        if self.historical_query_key != Some(key) {
            self.historical_query_key = Some(key);
            self.background
                .send(UiCommand::FetchProcessHistory { from_ms, to_ms });
        }
    }

    fn window_controls(&self, ui: &mut egui::Ui, theme: &Theme) {
        let is_max = ui.input(|i| i.viewport().maximized.unwrap_or(false));
        let btn_size = egui::vec2(34.0, 28.0);
        let corner = egui::CornerRadius::same(6);

        ui.spacing_mut().item_spacing.x = 2.0;

        // Close (placed first because caller uses right_to_left layout).
        let (close_rect, close_resp) = ui.allocate_exact_size(btn_size, egui::Sense::click());
        if close_resp.hovered() {
            ui.painter()
                .rect_filled(close_rect, corner, theme.palette.danger);
        }
        let close_fg = if close_resp.hovered() {
            if theme.palette.is_dark {
                theme.palette.text
            } else {
                theme.palette.tokens.card
            }
        } else {
            theme.palette.text_secondary
        };
        let c = close_rect.center();
        let r = 4.5;
        let stroke = egui::Stroke::new(1.4, close_fg);
        ui.painter()
            .line_segment([egui::pos2(c.x - r, c.y - r), egui::pos2(c.x + r, c.y + r)], stroke);
        ui.painter()
            .line_segment([egui::pos2(c.x + r, c.y - r), egui::pos2(c.x - r, c.y + r)], stroke);
        if close_resp.on_hover_text("Close").clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }

        // Maximize / Restore (reports physical pixel rect to garud-snap so
        // Windows 11 Snap Layouts activates on HTMAXBUTTON hover).
        let (max_rect, max_resp) = ui.allocate_exact_size(btn_size, egui::Sense::click());
        if let Some(snap) = &self.snap {
            let ppp = ui.ctx().pixels_per_point();
            snap.set_max_button_rect(garud_snap::PixelRect {
                left: (max_rect.min.x * ppp).round() as i32,
                top: (max_rect.min.y * ppp).round() as i32,
                right: (max_rect.max.x * ppp).round() as i32,
                bottom: (max_rect.max.y * ppp).round() as i32,
            });
        }
        let max_hovered = max_resp.hovered() || self.snap.as_ref().is_some_and(|s| s.is_max_hovered());
        let max_pressed = self.snap.as_ref().is_some_and(|s| s.is_max_pressed());
        if max_pressed {
            ui.painter()
                .rect_filled(max_rect, corner, theme.pill_track());
        } else if max_hovered {
            ui.painter().rect_filled(max_rect, corner, theme.hover_fill());
        }
        let max_fg = if max_hovered || max_pressed {
            theme.palette.text
        } else {
            theme.palette.text_secondary
        };
        let m_stroke = egui::Stroke::new(1.25, max_fg);
        let mc = max_rect.center();
        if is_max {
            let back = egui::Rect::from_center_size(mc + egui::vec2(1.5, -1.5), egui::vec2(7.5, 7.5));
            let front = egui::Rect::from_center_size(mc + egui::vec2(-1.5, 1.5), egui::vec2(7.5, 7.5));
            ui.painter().line_segment(
                [egui::pos2(back.min.x, back.min.y), egui::pos2(back.max.x, back.min.y)],
                m_stroke,
            );
            ui.painter().line_segment(
                [egui::pos2(back.max.x, back.min.y), egui::pos2(back.max.x, back.max.y)],
                m_stroke,
            );
            ui.painter()
                .rect_stroke(front, egui::CornerRadius::same(1), m_stroke, egui::StrokeKind::Inside);
        } else {
            let sq = egui::Rect::from_center_size(mc, egui::vec2(9.0, 9.0));
            ui.painter()
                .rect_stroke(sq, egui::CornerRadius::same(1), m_stroke, egui::StrokeKind::Inside);
        }
        if self.snap.is_none()
            && max_resp
                .on_hover_text(if is_max { "Restore" } else { "Maximize" })
                .clicked()
        {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Maximized(!is_max));
        }

        // Minimize
        let (min_rect, min_resp) = ui.allocate_exact_size(btn_size, egui::Sense::click());
        if min_resp.hovered() {
            ui.painter().rect_filled(min_rect, corner, theme.hover_fill());
        }
        let min_fg = if min_resp.hovered() {
            theme.palette.text
        } else {
            theme.palette.text_secondary
        };
        let minc = min_rect.center();
        ui.painter().line_segment(
            [
                egui::pos2(minc.x - 4.5, minc.y + 0.5),
                egui::pos2(minc.x + 4.5, minc.y + 0.5),
            ],
            egui::Stroke::new(1.35, min_fg),
        );
        if min_resp.on_hover_text("Minimize").clicked() {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }

        // Quiet visual separator between window buttons and app controls.
        let (sep_rect, _) = ui.allocate_exact_size(egui::vec2(10.0, 18.0), egui::Sense::hover());
        ui.painter().line_segment(
            [
                egui::pos2(sep_rect.center().x, sep_rect.min.y + 2.0),
                egui::pos2(sep_rect.center().x, sep_rect.max.y - 2.0),
            ],
            egui::Stroke::new(1.0, theme.palette.tokens.border.gamma_multiply(0.7)),
        );
    }

    fn control_bar_brand(&self, ui: &mut egui::Ui, theme: &Theme) {
        ui.add_space(2.0);
        crate::branding::render_brand_mark(ui, theme, 32.0);
        ui.add_space(6.0);
        ui.label(
            egui::RichText::new("Garud")
                .size(20.0)
                .color(theme.palette.text)
                .strong(),
        );
        ui.add_space(2.0);
        crate::branding::render_status_dot(
            ui,
            theme,
            !self.offline,
            self.paused,
            self.last_snapshot_at,
        );
    }

    fn enforcement_toggle(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        let disabled = self.offline || self.passive_bypass || self.enforcement_pending;
        let (dot_color, label, bg_tint, tip) = if self.offline {
            (
                theme.palette.text_secondary.gamma_multiply(0.55),
                "FW Offline",
                theme.pill_track(),
                "Firewall control unavailable while garud-daemon is offline".to_string(),
            )
        } else if self.passive_bypass {
            (
                theme.subsystem.temp,
                "FW Bypass",
                theme.subsystem.temp.gamma_multiply(if theme.palette.is_dark { 0.14 } else { 0.12 }),
                "Passive bypass mode is active (Left Shift held at daemon startup); enforcement stays off"
                    .to_string(),
            )
        } else if self.enforcement_pending {
            (
                theme.palette.accent,
                "FW …",
                theme.palette.accent.gamma_multiply(0.14),
                "Updating firewall enforcement…".to_string(),
            )
        } else if self.enforcement_enabled {
            let mut msg = "Firewall enforcement ON — click to pause (monitoring continues)".to_string();
            if let Some(err) = &self.enforcement_error {
                msg.push_str(&format!("\nLast error: {err}"));
            }
            (
                theme.palette.success,
                "FW On",
                theme.palette.success.gamma_multiply(if theme.palette.is_dark { 0.16 } else { 0.14 }),
                msg,
            )
        } else {
            let mut msg = "Firewall enforcement OFF — click to enable (monitoring continues)".to_string();
            if let Some(err) = &self.enforcement_error {
                msg.push_str(&format!("\nLast error: {err}"));
            }
            (
                theme.subsystem.temp,
                "FW Off",
                theme.subsystem.temp.gamma_multiply(if theme.palette.is_dark { 0.18 } else { 0.15 }),
                msg,
            )
        };

        let font = egui::FontId::proportional(12.0);
        let text_col = if self.offline {
            theme.palette.text_secondary.gamma_multiply(0.65)
        } else {
            theme.palette.text
        };
        let galley = ui
            .painter()
            .layout_no_wrap(label.to_string(), font.clone(), text_col);
        let desired = egui::vec2(galley.size().x + 34.0, 26.0);
        let sense = if disabled {
            egui::Sense::hover()
        } else {
            egui::Sense::click()
        };
        let (rect, resp) = ui.allocate_exact_size(desired, sense);
        let fill = if resp.hovered() && !disabled {
            dot_color.gamma_multiply(if theme.palette.is_dark { 0.25 } else { 0.22 })
        } else {
            bg_tint
        };
        let stroke = egui::Stroke::new(
            1.0,
            if self.offline {
                theme.palette.tokens.border.gamma_multiply(0.45)
            } else {
                dot_color.gamma_multiply(0.45)
            },
        );
        ui.painter()
            .rect(rect, egui::CornerRadius::same(12), fill, stroke, egui::StrokeKind::Inside);
        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(rect.min.x + 14.0, rect.center().y),
            egui::vec2(15.0, 15.0),
        );
        crate::icons::paint_icon(ui.painter(), icon_rect, crate::icons::Icon::Shield, dot_color, 1.45);
        ui.painter().text(
            egui::pos2(rect.min.x + 25.0, rect.center().y),
            egui::Align2::LEFT_CENTER,
            label,
            font,
            text_col,
        );
        if resp.on_hover_text(tip).clicked() {
            self.request_toggle_enforcement();
        }
    }

    fn request_toggle_enforcement(&mut self) {
        if self.offline || self.passive_bypass || self.enforcement_pending {
            return;
        }
        let next = !self.enforcement_enabled;
        self.enforcement_pending = true;
        self.enforcement_error = None;
        self.background
            .send(UiCommand::SetEnforcement { enabled: next });
    }

    fn poll_tray(&mut self, ctx: &egui::Context) {
        let events = match &self.tray {
            Some(tray) => tray.take_events(),
            None => return,
        };
        for event in events {
            match event {
                garud_tray::TrayEvent::ShowWindow => {
                    ctx.request_repaint();
                }
                garud_tray::TrayEvent::OpenMetricTab(metric) => {
                    self.shell_tab = ShellTab::Monitor;
                    self.metric_tab = match metric {
                        garud_tray::TrayMetric::Cpu | garud_tray::TrayMetric::CpuTemp => {
                            MetricTab::Cpu
                        }
                        garud_tray::TrayMetric::Gpu0 | garud_tray::TrayMetric::GpuTemp0 => {
                            let multi = self
                                .snapshot
                                .as_ref()
                                .is_some_and(|s| s.gpu.adapters.len() > 1);
                            if multi {
                                MetricTab::GpuAdapter(0)
                            } else {
                                MetricTab::Gpu
                            }
                        }
                        garud_tray::TrayMetric::Gpu1 | garud_tray::TrayMetric::GpuTemp1 => {
                            let multi = self
                                .snapshot
                                .as_ref()
                                .is_some_and(|s| s.gpu.adapters.len() > 1);
                            if multi {
                                MetricTab::GpuAdapter(1)
                            } else {
                                MetricTab::Gpu
                            }
                        }
                        garud_tray::TrayMetric::Ram => MetricTab::Memory,
                        garud_tray::TrayMetric::Disk => MetricTab::Disk,
                        garud_tray::TrayMetric::NetIn | garud_tray::TrayMetric::NetOut => {
                            MetricTab::Net
                        }
                        garud_tray::TrayMetric::Eagle => self.metric_tab,
                    };
                    ctx.request_repaint();
                }
                garud_tray::TrayEvent::ToggleEnforcement => {
                    self.request_toggle_enforcement();
                }
                garud_tray::TrayEvent::TogglePauseMonitoring => {
                    let next = !self.monitoring_paused;
                    self.monitoring_paused = next;
                    self.background
                        .send(UiCommand::SetMonitoringPaused { paused: next });
                    ctx.request_repaint();
                }
                garud_tray::TrayEvent::ToggleMiniGauge => {
                    self.ui_config.tray_mini_gauge = !self.ui_config.tray_mini_gauge;
                    save_ui_config(&self.ui_config);
                    ctx.request_repaint();
                }
                garud_tray::TrayEvent::QuickPin => {
                    if !self.offline && self.snapshot.is_some() {
                        self.open_pin_modal();
                    }
                    ctx.request_repaint();
                }
                garud_tray::TrayEvent::Quit => {
                    self.allow_quit = true;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }
    }

    fn build_tray_state(&self) -> garud_tray::TrayState {
        let opt_u8 = |v: Option<f32>| {
            v.filter(|t| t.is_finite() && *t > 0.0)
                .map(|t| t.round().clamp(0.0, 255.0) as u8)
        };
        let (
            cpu_pct,
            cpu_temp_c,
            gpu0_pct,
            gpu0_temp_c,
            gpu1_pct,
            gpu1_temp_c,
            ram_pct,
            disk_bps,
            net_down_bps,
            net_up_bps,
        ) = match &self.snapshot {
            Some(f) => {
                let ram = if f.memory.ram_total_bytes > 0 {
                    Some(
                        ((f.memory.ram_used_bytes as f64 / f.memory.ram_total_bytes as f64) * 100.0)
                            .round()
                            .clamp(0.0, 100.0) as u8,
                    )
                } else {
                    None
                };
                let g0 = f.gpu.adapters.first();
                let g1 = f.gpu.adapters.get(1);
                (
                    Some(f.cpu.usage_percent.round().clamp(0.0, 100.0) as u8),
                    opt_u8(f.cpu.package_temp_c),
                    g0.map(|a| a.util_pct.round().clamp(0.0, 100.0) as u8)
                        .or_else(|| Some(f.gpu.usage_percent.round().clamp(0.0, 100.0) as u8)),
                    g0.and_then(|a| opt_u8(a.temp_c)).or_else(|| opt_u8(f.gpu.temp_c)),
                    g1.map(|a| a.util_pct.round().clamp(0.0, 100.0) as u8),
                    g1.and_then(|a| opt_u8(a.temp_c)),
                    ram,
                    f.disk.read_bytes_per_sec.saturating_add(f.disk.write_bytes_per_sec),
                    f.network.down_bytes_per_sec,
                    f.network.up_bytes_per_sec,
                )
            }
            None => (None, None, None, None, None, None, None, 0, 0, 0),
        };
        let active_theme = self.theme();
        let rgb = |c: egui::Color32| (c.r(), c.g(), c.b());
        let popup_corner = match self.ui_config.notifications.toast_corner {
            ToastCorner::TopLeft => garud_tray::PopupCorner::TopLeft,
            ToastCorner::TopRight => garud_tray::PopupCorner::TopRight,
            ToastCorner::BottomLeft => garud_tray::PopupCorner::BottomLeft,
            ToastCorner::BottomRight => garud_tray::PopupCorner::BottomRight,
        };
        let popup_config = garud_tray::PopupConfig {
            theme: garud_tray::PopupTheme {
                bg: rgb(active_theme.palette.tokens.elevated),
                border: rgb(active_theme.palette.tokens.border),
                text: rgb(active_theme.palette.text),
                text_secondary: rgb(active_theme.palette.text_secondary),
                accent: rgb(active_theme.palette.accent),
                warn: rgb(active_theme.subsystem.temp),
                danger: rgb(active_theme.danger_text()),
                hover_bg: rgb(active_theme.pill_track()),
                is_dark: active_theme.palette.is_dark,
            },
            corner: popup_corner,
            duration_ms: u32::from(self.ui_config.notifications.toast_duration_sec)
                .saturating_mul(1000),
        };
        let mut active_metrics = [false; garud_tray::TRAY_METRIC_COUNT];
        let mut any_enabled = false;
        for id in &self.ui_config.tray_metrics {
            let m = garud_tray::TrayMetric::from_id(id);
            active_metrics[m as usize] = true;
            any_enabled = true;
        }
        if !any_enabled {
            active_metrics[garud_tray::TrayMetric::Eagle as usize] = true;
        }
        garud_tray::TrayState {
            online: !self.offline,
            enforcement_enabled: self.enforcement_enabled,
            passive_bypass: self.passive_bypass,
            monitoring_paused: self.monitoring_paused,
            cpu_pct,
            cpu_temp_c,
            gpu0_pct,
            gpu0_temp_c,
            gpu1_pct,
            gpu1_temp_c,
            ram_pct,
            disk_bps,
            net_down_bps,
            net_up_bps,
            mini_gauge: self.ui_config.tray_mini_gauge,
            tray_metric: garud_tray::TrayMetric::from_id(&self.ui_config.tray_metric),
            active_metrics,
            icon_style: garud_tray::TrayIconStyle::from_id(&self.ui_config.tray_icon_style),
            icon_rgb_override: self
                .ui_config
                .tray_icon_color_hex
                .as_deref()
                .and_then(parse_hex_color)
                .map(|c| (c.r(), c.g(), c.b())),
            popup_config,
        }
    }

    fn sync_tray_state(&self) {
        if let Some(tray) = &self.tray {
            tray.set_state(self.build_tray_state());
        }
    }

    fn active_tab_sample(&self) -> Option<&TelemetryFrame> {
        if let Some(frozen_ms) = self.chart_frozen_ms {
            let win_sec = self
                .custom_window_sec
                .map(|s| s.round() as i64)
                .unwrap_or_else(|| self.range.seconds());
            if let Some(frame) = self
                .series
                .frames_for_window_until(self.range, win_sec, Some(frozen_ms))
                .last()
                .copied()
            {
                return Some(frame);
            }
        }
        self.snapshot.as_ref()
    }

    fn selected_record(&self) -> Option<&ProcessRecord> {
        let (pid, start_ms) = self.selected_process?;
        self.processes
            .iter()
            .find(|p| p.pid == pid && p.start_time_ms == start_ms)
            .or_else(|| {
                self.apps_history
                    .iter()
                    .find(|p| p.pid == pid && p.start_time_ms == start_ms)
            })
            .or_else(|| {
                self.synthetic_exited_process
                    .as_ref()
                    .filter(|p| p.pid == pid && p.start_time_ms == start_ms)
            })
            .or_else(|| self.processes.iter().find(|p| p.pid == pid))
    }

    fn select_process_key(&mut self, key: ProcessKey) {
        self.synthetic_exited_process = None;
        self.selected_process = Some(key);
        self.action_feedback = None;
        if self.inspector_state.tab == InspectorTab::Sockets {
            self.inspector_state.loading_sockets = true;
            self.background.send(UiCommand::FetchSockets);
        }
        if !self.offline {
            if let Some(path) = self
                .selected_record()
                .map(|rec| rec.image_path.clone())
                .filter(|p| !p.trim().is_empty())
            {
                let already_loaded = self
                    .app_insight
                    .as_ref()
                    .is_some_and(|i| i.path.eq_ignore_ascii_case(&path));
                if !already_loaded {
                    self.inspector_state.loading_insights = true;
                    self.background.send(UiCommand::FetchAppInsights { path });
                }
            }
        }
    }
}

impl eframe::App for GarudApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        self.theme().palette.tokens.canvas.to_normalized_gamma_f32()
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_daemon();
        self.poll_updates();
        self.poll_tray(ui.ctx());
        self.sync_tray_state();
        self.sync_process_history();
        if self.shell_tab == ShellTab::Events {
            self.unread_events = 0;
        }

        // In-window shortcut for creating a manual timeline pin (Ctrl+Shift+N).
        if !self.offline
            && self.snapshot.is_some()
            && ui.input(|i| {
                i.key_pressed(egui::Key::N) && i.modifiers.command && i.modifiers.shift
            })
        {
            self.open_pin_modal();
        }

        // Ctrl+= / Ctrl+- / Ctrl+0 adjusts manual UI scale (80%..=180%, skipped while typing).
        if !ui.ctx().egui_wants_keyboard_input() {
            let zoom_action = ui.input(|i| {
                if !i.modifiers.command || i.modifiers.alt {
                    return None;
                }
                if i.key_pressed(egui::Key::Equals) || i.key_pressed(egui::Key::Plus) {
                    Some(10i16)
                } else if i.key_pressed(egui::Key::Minus) {
                    Some(-10i16)
                } else if i.key_pressed(egui::Key::Num0) {
                    Some(0i16)
                } else {
                    None
                }
            });
            if let Some(delta) = zoom_action {
                let next = if delta == 0 {
                    100
                } else {
                    crate::theme::step_ui_scale_pct(self.ui_config.ui_scale_pct, delta)
                };
                if next != self.ui_config.ui_scale_pct {
                    self.ui_config.ui_scale_pct = next;
                    crate::theme::apply_ui_zoom(ui.ctx(), next);
                    save_ui_config(&self.ui_config);
                }
            }
        }

        // Ctrl+T toggles Light / Dark theme mode (skipped while typing).
        if !ui.ctx().egui_wants_keyboard_input()
            && ui.input(|i| {
                i.key_pressed(egui::Key::T)
                    && i.modifiers.command
                    && !i.modifiers.shift
                    && !i.modifiers.alt
            })
        {
            self.ui_config.theme_mode = self.ui_config.theme_mode.toggled(ui.ctx().system_theme());
            save_ui_config(&self.ui_config);
        }

        // Ctrl+, opens Customize tab (skipped while typing).
        if !ui.ctx().egui_wants_keyboard_input()
            && ui.input(|i| {
                i.key_pressed(egui::Key::Comma)
                    && i.modifiers.command
                    && !i.modifiers.shift
                    && !i.modifiers.alt
            })
        {
            self.shell_tab = ShellTab::Customize;
        }

        // Ctrl+1..4 switches across the bottom ShellTabs (Monitor, Apps, Customize, Events).
        if !ui.ctx().egui_wants_keyboard_input() {
            let pressed_shell_idx = ui.input(|i| {
                if !i.modifiers.command || i.modifiers.shift || i.modifiers.alt {
                    return None;
                }
                i.events.iter().find_map(|ev| match ev {
                    egui::Event::Key {
                        key,
                        pressed: true,
                        repeat: false,
                        ..
                    } => digit_key_index(*key),
                    _ => None,
                })
            });
            match pressed_shell_idx {
                Some(0) => self.shell_tab = ShellTab::Monitor,
                Some(1) => self.shell_tab = ShellTab::Apps,
                Some(2) => self.shell_tab = ShellTab::Customize,
                Some(3) => {
                    self.shell_tab = ShellTab::Events;
                    self.unread_events = 0;
                }
                _ => {}
            }
        }

        // Hide to tray on window close unless the user clicked Quit Garud.
        if ui.input(|i| i.viewport().close_requested()) && !self.allow_quit {
            if let Some(tray) = &self.tray {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
                tray.hide_main_window();
            }
        }
        let ui_active = !self.paused
            && ui.input(|i| i.focused && !i.viewport().minimized.unwrap_or(false));
        self.background
            .set_sampling_state(self.ui_config.sampling_rate.as_ms(), ui_active);
        if let MetricTab::GpuAdapter(idx) = self.metric_tab {
            let count = self
                .snapshot
                .as_ref()
                .map(|s| s.gpu.adapters.len())
                .unwrap_or(0);
            if count <= 1 {
                self.metric_tab = MetricTab::Gpu;
            } else if idx >= count {
                self.metric_tab = MetricTab::GpuAdapter(0);
            }
        }
        self.request_history_if_needed(false);
        ui.ctx().request_repaint_after(Duration::from_secs(1));

        let mut theme = self.theme();
        let resolved_idx = self
            .ui_config
            .theme_mode
            .resolve_preset_index(self.ui_config.theme_index, ui.ctx().system_theme());
        let desired_theme_key = (resolved_idx, self.ui_config.accent_hex.clone());
        if self.applied_theme.as_ref() != Some(&desired_theme_key) {
            theme.apply(ui.ctx());
            *ui.style_mut() = (*ui.ctx().global_style()).clone();
            self.applied_theme = Some(desired_theme_key.clone());
        }

        let title_drag_id = egui::Id::unique("garud_titlebar_drag");
        let is_max = ui.input(|i| i.viewport().maximized.unwrap_or(false));
        let prev_bar_rect = ui
            .ctx()
            .data(|d| d.get_temp::<egui::Rect>(title_drag_id))
            .unwrap_or(egui::Rect::NOTHING);
        if prev_bar_rect.is_positive() {
            let drag_resp = ui.interact(prev_bar_rect, title_drag_id, egui::Sense::click_and_drag());
            if drag_resp.double_clicked() {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::Maximized(!is_max));
            } else if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
            }
        }

        let bar_panel = egui::Panel::top("title_bar")
            .frame(
                egui::Frame::NONE
                    .fill(theme.palette.tokens.canvas)
                    .inner_margin(egui::Margin::symmetric(10, 6)),
            )
            .show(ui, |ui| self.render_title_bar(ui, &theme));

        egui::Panel::top("sub_bar")
            .frame(
                egui::Frame::NONE
                    .fill(theme.palette.tokens.canvas)
                    .stroke(egui::Stroke::new(
                        1.0,
                        theme.palette.tokens.border.gamma_multiply(0.45),
                    ))
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ui, |ui| self.render_sub_bar(ui, &theme));

        egui::Panel::bottom("bottom_nav")
            .frame(
                egui::Frame::NONE
                    .fill(theme.palette.tokens.card)
                    .stroke(egui::Stroke::new(
                        1.0,
                        theme.palette.tokens.border.gamma_multiply(0.65),
                    ))
                    .inner_margin(egui::Margin::symmetric(12, 7)),
            )
            .show(ui, |ui| self.render_bottom_nav(ui, &theme));

        let safe_drag_rect = if is_max {
            bar_panel.response.rect
        } else {
            let r = bar_panel.response.rect;
            egui::Rect::from_min_max(
                egui::pos2(r.min.x + 5.0, r.min.y + 5.0),
                egui::pos2(r.max.x - 5.0, r.max.y),
            )
        };
        ui.ctx()
            .data_mut(|d| d.insert_temp(title_drag_id, safe_drag_rect));

        let resolved_idx = self
            .ui_config
            .theme_mode
            .resolve_preset_index(self.ui_config.theme_index, ui.ctx().system_theme());
        let desired_theme_key = (resolved_idx, self.ui_config.accent_hex.clone());
        if self.applied_theme.as_ref() != Some(&desired_theme_key) {
            theme = self.theme();
            theme.apply(ui.ctx());
            *ui.style_mut() = (*ui.ctx().global_style()).clone();
            self.applied_theme = Some(desired_theme_key);
        }

        if let Some(record) = self.selected_record().cloned() {
            self.inspector_state.sync_for_process(&record, &self.rules);
            let paused_ts_ms = self.chart_frozen_ms;
            let paused_frame = paused_ts_ms.and_then(|frozen_ms| {
                let win_sec = self
                    .custom_window_sec
                    .map(|s| s.round() as i64)
                    .unwrap_or_else(|| self.range.seconds())
                    .max(5);
                self.series
                    .frames_for_window_until(
                        self.range,
                        win_sec,
                        self.chart_view_end_ms.or(Some(frozen_ms)),
                    )
                    .into_iter()
                    .min_by_key(|f| (f.timestamp_ms - frozen_ms).abs())
            });
            let active_frame: Option<&TelemetryFrame> = if paused_ts_ms.is_some() {
                paused_frame
            } else {
                self.snapshot.as_ref()
            };
            let paused_samples_owned = paused_frame.map(samples_from_frame_peaks);
            let sample = if paused_ts_ms.is_some() {
                paused_samples_owned
                    .as_deref()
                    .and_then(|list| list.iter().find(|s| s.pid == record.pid))
            } else {
                (record.end_time_ms.is_none())
                    .then(|| self.process_samples.iter().find(|s| s.pid == record.pid))
                    .flatten()
            };
            let ram_total = active_frame
                .map(|s| s.memory.ram_total_bytes)
                .unwrap_or(0);
            let pid_services: &[core_ipc::ServiceInfo] = self
                .table_state
                .services_by_pid
                .get(&record.pid)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let outcome = render_inspector_drawer(
                ui,
                &theme,
                &mut self.inspector_state,
                &record,
                &self.processes,
                sample,
                &self.table_state.sparklines,
                &self.table_state.icon_textures,
                ram_total,
                &self.rules,
                &self.auto_rules,
                &self.sockets,
                pid_services,
                &self.events,
                self.app_insight.as_ref(),
                self.file_locks.as_ref(),
                self.action_feedback.as_ref(),
                active_frame,
                paused_ts_ms,
                &self.table_state.disabled_apps,
                &self.table_state.disabled_publishers,
                &self.background,
            );
            if let Some(name) = outcome.mute_alerts {
                self.mute_app_alerts(&name);
            }
            if let Some(parent_key) = outcome.select_process {
                self.select_process_key(parent_key);
            } else if !outcome.keep_open {
                self.selected_process = None;
                self.synthetic_exited_process = None;
            }
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(theme.palette.tokens.canvas)
                    .inner_margin(egui::Margin::symmetric(12, 6)),
            )
            .show(ui, |ui| {
                if !self.update_banner_dismissed {
                    if let Some(info) = self.available_update.clone() {
                        let col = theme.palette.accent;
                        let mut dismiss_upd = false;
                        egui::Frame::NONE
                            .fill(col.gamma_multiply(0.12))
                            .stroke(egui::Stroke::new(1.0, col.gamma_multiply(0.40)))
                            .corner_radius(theme.palette.tokens.radius)
                            .inner_margin(egui::Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "New Garud release available: {} (current v{})",
                                            info.tag,
                                            env!("CARGO_PKG_VERSION")
                                        ))
                                        .size(type_scale::BODY)
                                        .color(theme.palette.text),
                                    );
                                    if ui.link("Open release").clicked() {
                                        ui.ctx().open_url(egui::OpenUrl::new_tab(&info.html_url));
                                    }
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        egui::RichText::new("✕")
                                                            .size(type_scale::LABEL)
                                                            .color(theme.palette.text_secondary),
                                                    )
                                                    .fill(egui::Color32::TRANSPARENT)
                                                    .stroke(egui::Stroke::NONE),
                                                )
                                                .on_hover_text("Dismiss update banner")
                                                .clicked()
                                            {
                                                dismiss_upd = true;
                                            }
                                        },
                                    );
                                });
                            });
                        if dismiss_upd {
                            self.update_banner_dismissed = true;
                        }
                        ui.add_space(6.0);
                    }
                }
                // Surface action feedback / daemon errors (including "Restart as Admin"
                // when an unprivileged UI sends a privileged control command).
                let show_feedback_banner = match self.action_feedback.as_ref() {
                    Some((msg, is_err)) => {
                        self.selected_process.is_none()
                            || (*is_err && msg.contains("Administrator rights"))
                    }
                    None => false,
                };
                if show_feedback_banner {
                    if let Some((msg, is_err)) = self.action_feedback.clone() {
                        let needs_admin = is_err && msg.contains("Administrator rights");
                        let color = if is_err {
                            theme.palette.danger
                        } else {
                            theme.palette.success
                        };
                        let mut dismiss = false;
                        let mut restart_admin = false;
                        egui::Frame::NONE
                            .fill(color.gamma_multiply(0.14))
                            .stroke(egui::Stroke::new(1.0, color.gamma_multiply(0.35)))
                            .corner_radius(theme.palette.tokens.radius)
                            .inner_margin(egui::Margin::symmetric(10, 6))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::Label::new(
                                            egui::RichText::new(&msg)
                                                .size(crate::theme::type_scale::BODY)
                                                .color(color),
                                        )
                                        .wrap(),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .add(
                                                    egui::Button::new(
                                                        egui::RichText::new("✕")
                                                            .size(crate::theme::type_scale::LABEL)
                                                            .color(color),
                                                    )
                                                    .fill(egui::Color32::TRANSPARENT)
                                                    .stroke(egui::Stroke::NONE),
                                                )
                                                .on_hover_text("Dismiss message")
                                                .clicked()
                                            {
                                                dismiss = true;
                                            }
                                            if needs_admin
                                                && ui
                                                    .add(
                                                        egui::Button::new(
                                                            egui::RichText::new("Restart as Admin")
                                                                .size(
                                                                    crate::theme::type_scale::LABEL,
                                                                )
                                                                .strong()
                                                                .color(theme.palette.text),
                                                        )
                                                        .fill(theme.palette.accent.gamma_multiply(0.28))
                                                        .stroke(egui::Stroke::new(
                                                            1.0,
                                                            theme.palette.accent,
                                                        ))
                                                        .corner_radius(
                                                            theme.palette.tokens.radius,
                                                        ),
                                                    )
                                                    .on_hover_text(
                                                        "Relaunch Garud UI with Administrator rights (UAC prompt)",
                                                    )
                                                    .clicked()
                                            {
                                                restart_admin = true;
                                            }
                                        },
                                    );
                                });
                            });
                        if restart_admin {
                            if garud_tray::relaunch_as_admin() {
                                self.allow_quit = true;
                                ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
                            } else {
                                self.action_feedback = Some((
                                    "Elevation was cancelled. Right-click Garud UI and choose 'Run as administrator' to manage processes or firewall rules.".to_string(),
                                    true,
                                ));
                            }
                        } else if dismiss {
                            self.action_feedback = None;
                        }
                        ui.add_space(6.0);
                    }
                }
                let need_outer_vscroll =
                    self.shell_tab == ShellTab::Monitor && ui.available_height() < 640.0;
                let mut render_main_content = |ui: &mut egui::Ui| match self.shell_tab {
                    ShellTab::Monitor => {
                        let mut select_from_chart: Option<ProcessKey> = None;
                        let mut delete_pin: Option<(i64, String)> = None;
                        if self.offline || self.snapshot.is_none() {
                            render_offline_banner(ui, &theme, self.error.as_ref());
                        } else if render_dashboard(
                            ui,
                            &theme,
                            &self.ui_config,
                            self.metric_tab,
                            &self.series,
                            &self.events,
                            &self.processes,
                            &self.table_state.icon_textures,
                            self.snapshot.as_ref(),
                            &mut self.range,
                            &mut self.custom_window_sec,
                            &mut self.event_filter,
                            self.last_snapshot_at,
                            self.paused,
                            !self.offline,
                            self.loading_history,
                            &mut self.deep_zoom,
                            &mut self.zoomed,
                            &mut self.reset_zoom,
                            &mut self.hover_x,
                            &mut self.chart_frozen_ms,
                            &mut self.chart_view_end_ms,
                            &mut self.pinned_hover,
                            &mut select_from_chart,
                            &mut delete_pin,
                        ) {
                            self.reset_zoom = true;
                            self.zoomed = false;
                            self.chart_frozen_ms = None;
                            self.chart_view_end_ms = None;
                            self.pinned_hover = None;
                            self.request_history_if_needed(true);
                        }
                        if let Some((timestamp_ms, note)) = delete_pin {
                            if !self.offline {
                                self.background
                                    .send(UiCommand::DeleteManualPin { timestamp_ms, note });
                            }
                        }
                        if let Some(key) = select_from_chart {
                            self.select_process_key(key);
                        }

                        // Real drag-resizable splitter between Monitor charts/scrubber and Running Apps.
                        let split_h = 10.0;
                        let (split_rect, split_resp) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width(), split_h),
                            egui::Sense::drag(),
                        );
                        if split_resp.hovered() || split_resp.dragged() {
                            ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
                        }
                        let bar_w = if split_resp.dragged() {
                            84.0
                        } else if split_resp.hovered() {
                            64.0
                        } else {
                            42.0
                        };
                        let bar_col = if split_resp.dragged() {
                            theme.palette.accent.gamma_multiply(0.9)
                        } else if split_resp.hovered() {
                            theme.palette.text_secondary.gamma_multiply(0.75)
                        } else {
                            theme.palette.tokens.border.gamma_multiply(0.75)
                        };
                        let bar_rect = egui::Rect::from_center_size(
                            split_rect.center(),
                            egui::vec2(bar_w, if split_resp.hovered() || split_resp.dragged() { 3.5 } else { 2.5 }),
                        );
                        ui.painter().rect_filled(
                            bar_rect,
                            egui::CornerRadius::same(2),
                            bar_col,
                        );
                        if split_resp.dragged() {
                            let approx_body_h = (ui.ctx().content_rect().height() * 0.80).max(260.0);
                            let dy_pct = (split_resp.drag_delta().y / approx_body_h) * 100.0;
                            let next = crate::theme::clamp_monitor_split_pct(
                                (f32::from(self.ui_config.monitor_split_pct) + dy_pct)
                                    .round()
                                    .clamp(0.0, 100.0) as u16,
                            );
                            if next != self.ui_config.monitor_split_pct {
                                self.ui_config.monitor_split_pct = next;
                            }
                        }
                        if split_resp.drag_stopped() {
                            save_ui_config(&self.ui_config);
                        }
                        split_resp.on_hover_text("Drag to resize graphs vs. running apps");

                        ui.add_space(2.0);
                        let historical_label = self.chart_frozen_ms.map(|ms| {
                            crate::lanes::format_local_clock(
                                ms as f64 / 1000.0,
                                self.range == Range::Live,
                            )
                        });
                        let (table_processes, paused_samples): (
                            std::borrow::Cow<'_, [ProcessRecord]>,
                            Option<Vec<ProcessSample>>,
                        ) = if let Some(frozen_ms) = self.chart_frozen_ms {
                            let base_procs = if !self.historical_processes.is_empty() {
                                self.historical_processes.as_slice()
                            } else {
                                self.processes.as_slice()
                            };
                            let win_sec = self
                                .custom_window_sec
                                .map(|s| s.round() as i64)
                                .unwrap_or_else(|| self.range.seconds())
                                .max(5);
                            let frames = self.series.frames_for_window_until(
                                self.range,
                                win_sec,
                                self.chart_view_end_ms.or(Some(frozen_ms)),
                            );
                            let nearest = frames
                                .iter()
                                .min_by_key(|f| (f.timestamp_ms - frozen_ms).abs())
                                .copied();
                            let samples = nearest.map(samples_from_frame_peaks).unwrap_or_default();
                            // Guarantee every PID shown in the paused popup also has a
                            // row in the paused table even if SQLite missed a short-lived app.
                            let mut merged = base_procs.to_vec();
                            let present: std::collections::HashSet<u32> =
                                merged.iter().map(|r| r.pid).collect();
                            for s in &samples {
                                if s.pid != 0 && !present.contains(&s.pid) {
                                    merged.push(ProcessRecord {
                                        pid: s.pid,
                                        parent_pid: 0,
                                        image_path: s.name.clone(),
                                        command_line: String::new(),
                                        working_directory: String::new(),
                                        start_time_ms: frozen_ms,
                                        end_time_ms: Some(frozen_ms),
                                        exit_code: None,
                                        user: String::new(),
                                        session_id: 0,
                                        integrity: core_ipc::IntegrityLevel::default(),
                                        signature: core_ipc::SignatureStatus::Unsigned,
                                        publisher: None,
                                    });
                                }
                            }
                            (std::borrow::Cow::Owned(merged), Some(samples))
                        } else {
                            (std::borrow::Cow::Borrowed(self.processes.as_slice()), None)
                        };
                        let table_samples: &[ProcessSample] = match paused_samples.as_deref() {
                            Some(ps) => ps,
                            None => &self.process_samples,
                        };
                        self.table_state.privacy_by_exe =
                            crate::apps_dir::build_privacy_map(&self.events, table_processes.as_ref());
                        if let Some(table_event) = render_process_table(
                            ui,
                            &theme,
                            &mut self.table_state,
                            self.metric_tab,
                            table_processes.as_ref(),
                            table_samples,
                            &self.rules,
                            &self.auto_rules,
                            self.snapshot
                                .as_ref()
                                .map(|s| s.memory.ram_total_bytes)
                                .unwrap_or(0),
                            &mut self.search,
                            &mut self.search_expanded,
                            historical_label.as_deref(),
                            self.selected_process,
                            &self.background,
                            true,
                        ) {
                            match table_event {
                                TableEvent::Selected(key) => {
                                    self.select_process_key(key);
                                }
                                TableEvent::OpenFirewall(key) => {
                                    self.selected_process = Some(key);
                                    self.inspector_state.tab = InspectorTab::Firewall;
                                    self.inspector_state.fw_mode =
                                        core_ipc::FirewallMode::BlockRemoteEndpoint;
                                    self.action_feedback = None;
                                }
                                TableEvent::MuteAlerts(name) => {
                                    self.mute_app_alerts(&name);
                                }
                            }
                        }
                    }
                    ShellTab::Apps => {
                        if !self.offline && !self.apps_history_fetched {
                            self.apps_history_fetched = true;
                            let to_ms = now_unix_ms() as i64 + 60_000;
                            let from_ms = to_ms.saturating_sub(7 * 86_400 * 1000);
                            self.apps_history_query_key = Some((from_ms, to_ms));
                            self.background
                                .send(UiCommand::FetchProcessHistory { from_ms, to_ms });
                        }
                        centered_full_height(ui, APPS_CONTENT_CAP, |ui| {
                            if let Some(err) = &self.auto_rules_error {
                                ui.label(
                                    egui::RichText::new(format!("rules.toml warning: {err}"))
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.danger),
                                );
                            }
                            if let Some(err) = &self.enforcement_error {
                                ui.label(
                                    egui::RichText::new(format!("firewall toggle error: {err}"))
                                        .size(type_scale::LABEL)
                                        .color(theme.subsystem.temp),
                                );
                            }
                            let groups = build_publisher_groups(
                                &self.processes,
                                &self.apps_history,
                                &self.process_samples,
                                &self.events,
                                &self.rules,
                                &self.auto_rules,
                                &self.table_state.disabled_apps,
                                &self.table_state.disabled_publishers,
                                &self.apps_dir_state.friendly_names,
                                &self.search,
                                self.apps_dir_state.run_filter,
                                self.apps_dir_state.activity_filter,
                                self.apps_dir_state.disabled_only,
                            );
                            if let Some(table_event) = render_apps_directory(
                                ui,
                                &theme,
                                &mut self.apps_dir_state,
                                &groups,
                                &self.table_state.icon_textures,
                                &self.background,
                            ) {
                                match table_event {
                                    TableEvent::Selected(key) => {
                                        self.select_process_key(key);
                                    }
                                    TableEvent::OpenFirewall(key) => {
                                        self.selected_process = Some(key);
                                        self.inspector_state.tab = InspectorTab::Firewall;
                                        self.inspector_state.fw_mode =
                                            core_ipc::FirewallMode::BlockRemoteEndpoint;
                                        self.action_feedback = None;
                                    }
                                    TableEvent::MuteAlerts(name) => {
                                        self.mute_app_alerts(&name);
                                    }
                                }
                            }
                        });
                    }
                    ShellTab::Customize => {
                        centered_full_height(ui, CUSTOMIZE_CONTENT_CAP, |ui| {
                            self.render_customize_view(ui, &theme);
                        });
                    }
                    ShellTab::Events => {
                        let mut delete_pin: Option<(i64, String)> = None;
                        let mut select_event_proc: Option<ProcessKey> = None;
                        let mut select_event_exited: Option<ProcessRecord> = None;
                        let mut restore_cleared = false;
                        centered_full_height(ui, EVENTS_CONTENT_CAP, |ui| {
                            let now_ms = self
                                .snapshot
                                .as_ref()
                                .map(|s| s.timestamp_ms)
                                .unwrap_or_else(|| crate::theme::now_unix_ms() as i64);
                            let friendly_hint = self.app_insight.as_ref().and_then(|ins| {
                                let fv = ins.file_version.as_ref()?;
                                let label = if !fv.product_name.trim().is_empty() {
                                    fv.product_name.as_str()
                                } else if !fv.file_description.trim().is_empty() {
                                    fv.file_description.as_str()
                                } else {
                                    return None;
                                };
                                Some((ins.path.as_str(), label))
                            });
                            render_events_view(
                                ui,
                                &theme,
                                &self.events,
                                &self.processes,
                                &self.table_state.icon_textures,
                                friendly_hint,
                                &mut self.event_filter,
                                &self.events_filters,
                                self.ui_config.events_cleared_before_ms,
                                self.ui_config.notifications.show_launch_summaries,
                                now_ms,
                                &mut select_event_proc,
                                &mut select_event_exited,
                                &mut restore_cleared,
                                &mut delete_pin,
                                false,
                            );
                        });
                        if restore_cleared {
                            self.ui_config.events_cleared_before_ms = None;
                            save_ui_config(&self.ui_config);
                        }
                        if let Some(key) = select_event_proc {
                            self.select_process_key(key);
                        } else if let Some(ex) = select_event_exited {
                            let key = (ex.pid, ex.start_time_ms);
                            self.synthetic_exited_process = Some(ex);
                            self.selected_process = Some(key);
                            self.action_feedback = None;
                        }
                        if let Some((timestamp_ms, note)) = delete_pin {
                            if !self.offline {
                                self.background
                                    .send(UiCommand::DeleteManualPin { timestamp_ms, note });
                            }
                        }
                    }
                };
                if need_outer_vscroll {
                    egui::ScrollArea::vertical()
                        .id_salt("main_content_vscroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| render_main_content(ui));
                } else {
                    render_main_content(ui);
                }
            });

        self.render_pin_modal(ui.ctx(), &theme);
        self.render_toasts(ui.ctx(), &theme);
        handle_frameless_resize(ui, &theme);
    }
}

fn handle_frameless_resize(ui: &mut egui::Ui, theme: &Theme) {
    let is_max = ui.input(|i| i.viewport().maximized.unwrap_or(false));
    let is_fullscreen = ui.input(|i| i.viewport().fullscreen.unwrap_or(false));
    if is_max || is_fullscreen {
        return;
    }
    let rect = ui.ctx().content_rect();
    ui.ctx()
        .layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::unique("garud_window_border"),
        ))
        .rect_stroke(
            rect,
            egui::CornerRadius::ZERO,
            egui::Stroke::new(1.0, theme.palette.tokens.border),
            egui::StrokeKind::Inside,
        );

    let Some(pos) = ui.input(|i| i.pointer.hover_pos()) else {
        return;
    };
    const EDGE: f32 = 5.0;
    const CORNER: f32 = 10.0;
    let left = pos.x - rect.min.x;
    let right = rect.max.x - pos.x;
    let top = pos.y - rect.min.y;
    let bottom = rect.max.y - pos.y;
    if left < -2.0 || right < -2.0 || top < -2.0 || bottom < -2.0 {
        return;
    }
    let dir = match (left <= CORNER, right <= CORNER, top <= CORNER, bottom <= CORNER) {
        (true, _, true, _) if left <= EDGE || top <= EDGE => Some(egui::ResizeDirection::NorthWest),
        (_, true, true, _) if right <= EDGE || top <= EDGE => Some(egui::ResizeDirection::NorthEast),
        (true, _, _, true) if left <= EDGE || bottom <= EDGE => Some(egui::ResizeDirection::SouthWest),
        (_, true, _, true) if right <= EDGE || bottom <= EDGE => Some(egui::ResizeDirection::SouthEast),
        _ if top <= EDGE => Some(egui::ResizeDirection::North),
        _ if bottom <= EDGE => Some(egui::ResizeDirection::South),
        _ if left <= EDGE => Some(egui::ResizeDirection::West),
        _ if right <= EDGE => Some(egui::ResizeDirection::East),
        _ => None,
    };
    if let Some(dir) = dir {
        let cursor = match dir {
            egui::ResizeDirection::North | egui::ResizeDirection::South => {
                egui::CursorIcon::ResizeVertical
            }
            egui::ResizeDirection::East | egui::ResizeDirection::West => {
                egui::CursorIcon::ResizeHorizontal
            }
            egui::ResizeDirection::NorthWest | egui::ResizeDirection::SouthEast => {
                egui::CursorIcon::ResizeNwSe
            }
            egui::ResizeDirection::NorthEast | egui::ResizeDirection::SouthWest => {
                egui::CursorIcon::ResizeNeSw
            }
        };
        ui.ctx().set_cursor_icon(cursor);
        if ui.input(|i| i.pointer.primary_pressed()) {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::BeginResize(dir));
        }
    }
}

fn render_in_use_toggle_pill(ui: &mut egui::Ui, theme: &Theme, in_use: bool) -> bool {
    let (label, col) = if in_use {
        ("In Use", theme.chart.net_down)
    } else {
        ("Hidden", theme.palette.text_secondary)
    };
    ui.add(
        egui::Button::new(
            egui::RichText::new(label)
                .size(type_scale::MICRO)
                .color(col)
                .strong(),
        )
        .fill(col.gamma_multiply(if in_use { 0.16 } else { 0.10 }))
        .stroke(egui::Stroke::new(1.0, col.gamma_multiply(0.45)))
        .corner_radius(egui::CornerRadius::same(10)),
    )
    .on_hover_text(if in_use {
        "Click to hide"
    } else {
        "Click to show"
    })
    .clicked()
}

fn render_in_use_pill(ui: &mut egui::Ui, theme: &Theme, in_use: bool) {
    let (label, fg, bg) = if in_use {
        (
            "In Use",
            theme.palette.success,
            theme.palette.success.gamma_multiply(0.18),
        )
    } else {
        (
            "Hidden",
            theme.palette.text_secondary,
            theme.pill_track(),
        )
    };
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new(label)
                    .size(type_scale::MICRO)
                    .color(fg),
            );
        });
}

fn metric_tab_icon(tab: MetricTab) -> crate::icons::Icon {
    match tab {
        MetricTab::All => crate::icons::Icon::Grid,
        MetricTab::Cpu => crate::icons::Icon::Cpu,
        MetricTab::Memory => crate::icons::Icon::Memory,
        MetricTab::Gpu | MetricTab::GpuAdapter(_) => crate::icons::Icon::Gpu,
        MetricTab::Disk => crate::icons::Icon::Disk,
        MetricTab::Net => crate::icons::Icon::Net,
        MetricTab::Processes => crate::icons::Icon::Processes,
        MetricTab::Temps => crate::icons::Icon::Temp,
        MetricTab::Power => crate::icons::Icon::Bolt,
    }
}

/// Converts a paused `TelemetryFrame`'s `peaks` into synthetic per-PID
/// `ProcessSample`s so the Running Apps table and chart popup share the exact
/// same sample bucket and values instead of mixing live samples into paused views.
fn samples_from_frame_peaks(frame: &TelemetryFrame) -> Vec<ProcessSample> {
    let mut by_pid: std::collections::HashMap<u32, ProcessSample> =
        std::collections::HashMap::new();
    let ensure = |map: &mut std::collections::HashMap<u32, ProcessSample>,
                  pid: u32,
                  name: &str| {
        map.entry(pid).or_insert_with(|| ProcessSample {
            pid,
            parent_pid: 0,
            name: name.to_string(),
            cpu_percent: 0.0,
            ram_bytes: 0,
            disk_read_bytes_per_sec: 0,
            disk_write_bytes_per_sec: 0,
            net_down_bytes_per_sec: None,
            net_up_bytes_per_sec: None,
            private_bytes: None,
            is_suspended: false,
            gpu_percent: 0.0,
            est_power_mw: None,
        });
    };
    for t in &frame.peaks.cpu {
        if t.pid != 0 {
            ensure(&mut by_pid, t.pid, &t.name);
            if let Some(s) = by_pid.get_mut(&t.pid) {
                s.cpu_percent = t.value as f32;
            }
        }
    }
    for t in &frame.peaks.memory {
        if t.pid != 0 {
            ensure(&mut by_pid, t.pid, &t.name);
            if let Some(s) = by_pid.get_mut(&t.pid) {
                s.ram_bytes = t.value.max(0.0) as u64;
            }
        }
    }
    for t in &frame.peaks.disk {
        if t.pid != 0 {
            ensure(&mut by_pid, t.pid, &t.name);
            if let Some(s) = by_pid.get_mut(&t.pid) {
                s.disk_read_bytes_per_sec = t.value.max(0.0) as u64;
            }
        }
    }
    for t in &frame.peaks.net {
        if t.pid != 0 {
            ensure(&mut by_pid, t.pid, &t.name);
            if let Some(s) = by_pid.get_mut(&t.pid) {
                s.net_down_bytes_per_sec = Some(t.value.max(0.0) as u64);
            }
        }
    }
    for t in &frame.peaks.gpu {
        if t.pid != 0 {
            ensure(&mut by_pid, t.pid, &t.name);
            if let Some(s) = by_pid.get_mut(&t.pid) {
                s.gpu_percent = t.value.clamp(0.0, 100.0) as f32;
            }
        }
    }
    by_pid.into_values().collect()
}

fn format_compact_rate(value_per_sec: f32) -> String {
    if value_per_sec >= 1000.0 {
        format!("{:.1}G", value_per_sec / 1000.0)
    } else if value_per_sec >= 10.0 {
        format!("{value_per_sec:.0}M")
    } else if value_per_sec >= 0.1 {
        format!("{value_per_sec:.1}M")
    } else if value_per_sec > 0.0005 {
        let k = (value_per_sec * 1000.0).round().max(1.0);
        format!("{k:.0}K")
    } else {
        "0M".to_string()
    }
}

fn format_tab_readout(
    tab: MetricTab,
    sample: Option<&TelemetryFrame>,
    base_tip: Option<&str>,
    paused: bool,
    theme: &Theme,
    config: &crate::theme::UiConfig,
) -> (
    Option<String>,
    Option<&'static str>,
    Option<egui::Color32>,
    Option<String>,
) {
    let Some(f) = sample else {
        return (None, None, None, base_tip.map(str::to_string));
    };
    let suffix = if paused { " (paused)" } else { "" };
    let heat = config.heat_zones;
    match tab {
        MetricTab::All => (
            None,
            None,
            None,
            Some(format!("Overview of all subsystems{suffix}")),
        ),
        MetricTab::Cpu => {
            let pct = f.cpu.usage_percent.clamp(0.0, 100.0);
            let mut tip = format!("CPU {pct:.1}%{suffix}");
            if let Some(temp) = f.cpu.package_temp_c {
                tip.push_str(&format!(" · {temp:.0} °C"));
            }
            let col = theme.usage_color(f64::from(pct), 60.0, 85.0, theme.chart.cpu, heat);
            (Some(format!("{pct:.0}%")), Some("100%"), Some(col), Some(tip))
        }
        MetricTab::Memory => {
            let used_gb = f.memory.ram_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let total_gb = f.memory.ram_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);
            let pct = if f.memory.ram_total_bytes > 0 {
                (used_gb / total_gb * 100.0).clamp(0.0, 100.0)
            } else {
                0.0
            };
            let col = theme.usage_color(pct, 70.0, 88.0, theme.chart.memory, heat);
            (
                Some(format!("{pct:.0}%")),
                Some("100%"),
                Some(col),
                Some(format!(
                    "Memory {used_gb:.1} / {total_gb:.1} GB ({pct:.0}%){suffix}"
                )),
            )
        }
        MetricTab::Gpu => {
            let pct = f.gpu.usage_percent.clamp(0.0, 100.0);
            let mut tip = base_tip
                .map(str::to_string)
                .unwrap_or_else(|| "GPU".to_string());
            tip.push_str(&format!(" · {pct:.1}%{suffix}"));
            if f.gpu.vram_total_bytes > 0 {
                tip.push_str(&format!(
                    " · VRAM {:.1}/{:.1} GB",
                    f.gpu.vram_used_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
                    f.gpu.vram_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0)
                ));
            }
            let col = theme.usage_color(f64::from(pct), 60.0, 85.0, theme.chart.gpu0, heat);
            (Some(format!("{pct:.0}%")), Some("100%"), Some(col), Some(tip))
        }
        MetricTab::GpuAdapter(idx) => {
            let Some(adapter) = f.gpu.adapters.get(idx) else {
                return (None, None, None, base_tip.map(str::to_string));
            };
            let pct = adapter.util_pct.clamp(0.0, 100.0);
            let mut tip = base_tip
                .map(str::to_string)
                .unwrap_or_else(|| adapter.name.clone());
            tip.push_str(&format!(" · {pct:.1}%{suffix}"));
            if adapter.vram_total_mb > 0 {
                tip.push_str(&format!(
                    " · VRAM {:.1}/{:.1} GB",
                    adapter.vram_used_mb as f32 / 1024.0,
                    adapter.vram_total_mb as f32 / 1024.0
                ));
            }
            let base = if idx % 2 == 0 {
                theme.chart.gpu0
            } else {
                theme.chart.gpu1
            };
            let col = theme.usage_color(f64::from(pct), 60.0, 85.0, base, heat);
            (Some(format!("{pct:.0}%")), Some("100%"), Some(col), Some(tip))
        }
        MetricTab::Disk => {
            let r_mb = f.disk.read_bytes_per_sec as f32 / 1_000_000.0;
            let w_mb = f.disk.write_bytes_per_sec as f32 / 1_000_000.0;
            let total_mb = r_mb + w_mb;
            let col =
                theme.usage_color(f64::from(total_mb), 50.0, 250.0, theme.chart.disk_read, heat);
            (
                Some(format_compact_rate(total_mb)),
                Some("99.9M"),
                Some(col),
                Some(format!("Disk R {r_mb:.1} / W {w_mb:.1} MB/s{suffix}")),
            )
        }
        MetricTab::Net => {
            let d_mbps = f.network.down_bytes_per_sec as f32 * 8.0 / 1_000_000.0;
            let u_mbps = f.network.up_bytes_per_sec as f32 * 8.0 / 1_000_000.0;
            let total_mbps = d_mbps + u_mbps;
            let col = match config.net_heat.thresholds() {
                Some((w, h)) => {
                    theme.usage_color(f64::from(total_mbps), w, h, theme.chart.net_down, heat)
                }
                None => theme.chart.net_down,
            };
            (
                Some(format_compact_rate(total_mbps)),
                Some("99.9M"),
                Some(col),
                Some(format!("Network ↓ {d_mbps:.2} / ↑ {u_mbps:.2} Mbps{suffix}")),
            )
        }
        MetricTab::Processes => (
            Some(format!("{}", f.process_count)),
            Some("999"),
            Some(theme.chart.processes),
            Some(format!("{} running processes{suffix}", f.process_count)),
        ),
        MetricTab::Temps => {
            let hottest = [
                f.cpu
                    .package_temp_c
                    .map(|t| (t, config.notifications.cpu_gpu_temp_c, theme.chart.cpu)),
                f.disk
                    .temp_c
                    .map(|t| (t, config.notifications.disk_temp_c, theme.chart.disk_read)),
                f.gpu
                    .adapters
                    .iter()
                    .enumerate()
                    .filter_map(|(i, a)| {
                        let base = if i % 2 == 0 {
                            theme.chart.gpu0
                        } else {
                            theme.chart.gpu1
                        };
                        a.temp_c
                            .map(|t| (t, config.notifications.cpu_gpu_temp_c, base))
                    })
                    .max_by(|a, b| a.0.total_cmp(&b.0)),
            ]
            .into_iter()
            .flatten()
            .filter(|(t, _, _)| t.is_finite() && *t > 0.0)
            .max_by(|a, b| a.0.total_cmp(&b.0));
            match hottest {
                Some((t, thr, base)) => (
                    Some(format!("{t:.0}°")),
                    Some("99°"),
                    Some(theme.temp_color(t, thr, base)),
                    Some(format!("Hottest sensor {t:.0} °C{suffix}")),
                ),
                None => (
                    None,
                    None,
                    None,
                    Some(format!("No temperature sensors available{suffix}")),
                ),
            }
        }
        MetricTab::Power => {
            if let Some(mw) = f.battery.power_draw_mw.filter(|w| w.is_finite() && *w > 0.0) {
                let watts = mw / 1000.0;
                (
                    Some(format!("{watts:.0}W")),
                    Some("99W"),
                    Some(theme.subsystem.temp),
                    Some(format!("Power draw {watts:.1} W{suffix}")),
                )
            } else if let Some(pct) = f.battery.percent {
                let col = if pct <= 20.0 {
                    theme.palette.danger
                } else {
                    theme.chart.net_down
                };
                (
                    Some(format!("{pct:.0}%")),
                    Some("100%"),
                    Some(col),
                    Some(format!("Battery {pct:.0}%{suffix}")),
                )
            } else {
                (
                    None,
                    None,
                    None,
                    Some(format!("AC power / no battery reported{suffix}")),
                )
            }
        }
    }
}

fn offline_banner_copy(kind: OfflineKind) -> (&'static str, String) {
    match kind {
        OfflineKind::AccessDenied => (
            "Daemon pipe access was denied",
            "The Garud daemon pipe exists, but this process was denied access (elevation or permission mismatch).\n\
             Run the daemon and UI from the same portable folder under the same account."
                .to_string(),
        ),
        OfflineKind::NotFound => (
            "Background service is not running",
            format!(
                "Start the daemon from the same folder so the UI can reconnect automatically:\n{}",
                crate::pipe_client::daemon_start_hint()
            ),
        ),
        OfflineKind::Other => (
            "Background service is unavailable",
            format!(
                "Start the daemon from the same folder so the UI can reconnect automatically:\n{}",
                crate::pipe_client::daemon_start_hint()
            ),
        ),
    }
}

fn render_offline_banner(ui: &mut egui::Ui, theme: &Theme, error: Option<&PipeError>) {
    let kind = error.map(|err| err.kind).unwrap_or_default();
    let (title, guidance) = offline_banner_copy(kind);
    let resp = theme.card_frame(egui::Margin::same(16)).show(ui, |ui| {
        ui.label(
            egui::RichText::new(title)
                .size(16.0)
                .color(theme.subsystem.temp)
                .strong(),
        );
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(guidance)
                .size(12.5)
                .color(theme.palette.text_secondary),
        );
        if let Some(err) = error {
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(&err.message)
                    .size(11.5)
                    .color(theme.palette.text_secondary),
            );
        }
    });
    theme.paint_card_highlight(ui.painter(), resp.response.rect);
}

/// Resolves which DND preset pill should stay highlighted for the full snooze window.
fn active_dnd_preset(selected_ms: Option<u64>, current_rem: Option<u64>) -> Option<u64> {
    let rem = current_rem?;
    if let Some(s) = selected_ms {
        if rem <= s {
            return Some(s);
        }
    }
    DND_PRESETS
        .iter()
        .filter_map(|(dur, _)| *dur)
        .find(|&dur| dur >= rem)
        .or_else(|| DND_PRESETS.iter().rev().find_map(|(dur, _)| *dur))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_banner_copy_distinguishes_access_denied_from_not_running() {
        let (denied_title, denied_body) = offline_banner_copy(OfflineKind::AccessDenied);
        assert_eq!(denied_title, "Daemon pipe access was denied");
        assert!(denied_body.contains("pipe exists"), "{denied_body}");
        assert!(denied_body.contains("denied access"), "{denied_body}");
        assert!(denied_body.contains("elevation"), "{denied_body}");

        let (missing_title, missing_body) = offline_banner_copy(OfflineKind::NotFound);
        assert_eq!(missing_title, "Background service is not running");
        assert!(missing_body.contains("garud-daemon.exe"), "{missing_body}");
        assert!(!missing_body.contains("access was denied"), "{missing_body}");
    }

    #[test]
    fn compact_rate_formatting_is_terse_and_readable() {
        assert_eq!(format_compact_rate(0.0), "0M");
        assert_eq!(format_compact_rate(0.045), "45K");
        assert_eq!(format_compact_rate(3.42), "3.4M");
        assert_eq!(format_compact_rate(12.4), "12M");
        assert_eq!(format_compact_rate(1500.0), "1.5G");
    }

    #[test]
    fn centered_full_height_preserves_height_and_caps_width() {
        let ctx = egui::Context::default();
        let mut measured_w = 0.0_f32;
        let mut measured_h = 0.0_f32;
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1920.0, 900.0),
                )),
                ..Default::default()
            },
            |ui| {
                egui::CentralPanel::default().show(ui, |ui| {
                    centered_full_height(ui, 1920.0, |ui| {
                        measured_w = ui.available_width();
                        measured_h = ui.available_height();
                    });
                });
            },
        );
        out.textures_delta.clear();
        assert!(measured_w > 1880.0 && measured_w <= 1920.0, "got width {measured_w}");
        assert!(measured_h > 800.0, "height collapsed to {measured_h}");
    }

    #[test]
    fn tab_readouts_format_terse_values_and_paused_tooltips() {
        let mut frame = TelemetryFrame::default();
        frame.cpu.usage_percent = 14.4;
        frame.memory.ram_total_bytes = 16 * 1024 * 1024 * 1024;
        frame.memory.ram_used_bytes = 10 * 1024 * 1024 * 1024;
        frame.disk.read_bytes_per_sec = 3_400_000;
        frame.network.down_bytes_per_sec = 1_500_000; // 12 Mbps
        frame.gpu.usage_percent = 4.2;

        let theme = Theme::from_index(0);
        let cfg = crate::theme::UiConfig::default();

        let (all_d, all_r, all_c, _) =
            format_tab_readout(MetricTab::All, Some(&frame), None, false, &theme, &cfg);
        assert!(all_d.is_none() && all_r.is_none() && all_c.is_none());

        let (cpu_d, cpu_r, cpu_c, cpu_t) =
            format_tab_readout(MetricTab::Cpu, Some(&frame), None, true, &theme, &cfg);
        assert_eq!(cpu_d.as_deref(), Some("14%"));
        assert_eq!(cpu_r, Some("100%"));
        assert_eq!(cpu_c, Some(theme.chart.cpu));
        assert!(cpu_t.unwrap().contains("(paused)"));

        let (mem_d, _, mem_c, _) =
            format_tab_readout(MetricTab::Memory, Some(&frame), None, false, &theme, &cfg);
        assert_eq!(mem_d.as_deref(), Some("62%"));
        assert_eq!(mem_c, Some(theme.chart.memory));

        let (disk_d, disk_r, disk_c, _) =
            format_tab_readout(MetricTab::Disk, Some(&frame), None, false, &theme, &cfg);
        assert_eq!(disk_d.as_deref(), Some("3.4M"));
        assert_eq!(disk_r, Some("99.9M"));
        assert_eq!(disk_c, Some(theme.chart.disk_read));

        let (net_d, _, net_c, _) =
            format_tab_readout(MetricTab::Net, Some(&frame), None, false, &theme, &cfg);
        assert_eq!(net_d.as_deref(), Some("12M"));
        assert_eq!(net_c, Some(theme.chart.net_down));

        let (gpu_d, _, gpu_c, _) =
            format_tab_readout(MetricTab::Gpu, Some(&frame), None, false, &theme, &cfg);
        assert_eq!(gpu_d.as_deref(), Some("4%"));
        assert_eq!(gpu_c, Some(theme.chart.gpu0));

        frame.cpu.usage_percent = 95.0;
        let (_, _, hot_cpu_c, _) =
            format_tab_readout(MetricTab::Cpu, Some(&frame), None, false, &theme, &cfg);
        assert_eq!(hot_cpu_c, Some(theme.chart.high_a));

        frame.cpu.package_temp_c = Some(62.4);
        frame.disk.temp_c = Some(41.0);
        let (tmp_d, tmp_r, tmp_c, tmp_t) =
            format_tab_readout(MetricTab::Temps, Some(&frame), None, false, &theme, &cfg);
        assert_eq!(tmp_d.as_deref(), Some("62°"));
        assert_eq!(tmp_r, Some("99°"));
        assert_eq!(tmp_c, Some(theme.chart.cpu));
        assert!(tmp_t.unwrap().contains("62 °C"));
    }

    #[test]
    fn parse_endpoint_from_detail_extracts_pid_ip_and_port() {
        let v4 = parse_endpoint_from_detail("curl.exe (PID 4120) connected to 93.184.216.34:443");
        assert_eq!(v4, Some((4120, "93.184.216.34".to_string(), 443)));

        let v6 = parse_endpoint_from_detail("app.exe (PID 77) connected to [2001:db8::1]:8443");
        assert_eq!(v6, Some((77, "2001:db8::1".to_string(), 8443)));

        assert_eq!(parse_endpoint_from_detail("bad detail without endpoint"), None);
        assert_eq!(parse_endpoint_from_detail("app.exe (PID 5) connected to 1.2.3.4:0"), None);
    }

    #[test]
    fn active_dnd_preset_stays_highlighted_for_full_duration() {
        let two_h = 2 * 60 * 60_000;
        let one_h = 60 * 60_000;
        // Not snoozed -> Off.
        assert_eq!(active_dnd_preset(Some(two_h), None), None);
        // Selected 2h remains highlighted even when only 5m remain.
        assert_eq!(active_dnd_preset(Some(two_h), Some(5 * 60_000)), Some(two_h));
        // After restart (no in-memory selection), falls back to smallest preset >= remaining.
        assert_eq!(active_dnd_preset(None, Some(45 * 60_000)), Some(one_h));
    }
}
