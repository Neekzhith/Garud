//! Responsive, virtualized process list with Apps / Full Tree toggle,
//! deterministic monogram badges, floor-anchored Mesh sparklines, RAM column,
//! faint row dividers, and responsive column collapse below ~1020 px.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};

use core_ipc::{
    is_protected_process, rule_matches, AppIconBatch, AppIconRequest, AppRule, AutoRule,
    FirewallMode, ProcessRecord, ProcessSample, RuleSet, SignatureStatus, TimestampMs,
};
use egui_extras::{Column, TableBuilder};

use crate::charts;
use crate::lanes::MetricTab;
use crate::motion;
use crate::pipe_client::{Background, UiCommand};
use crate::theme::{StatusPillKind, Theme};

/// Process identity key (`pid` + `start_time_ms`) so reused PIDs never collide.
pub type ProcessKey = (u32, TimestampMs);

/// Process list view mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Grouped,
    Publisher,
    Tree,
}

/// Explicit Running vs. Exited filter for the Apps tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunStateFilter {
    Running,
    Exited,
}

/// Sortable columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Name,
    Pid,
    Ram,
    Disk,
    Net,
    Usage,
}

#[derive(Debug, Clone, Copy)]
enum SparkMetric {
    Cpu,
    Gpu,
    RamMb,
    DiskMbPerSec,
    NetMbps,
}

#[derive(Debug, Clone, Copy)]
struct SparkSample {
    cpu: f32,
    gpu: f32,
    ram_mb: f32,
    disk_mb_s: f32,
    net_mbps: f32,
}

/// Ring of recent per-PID values (~36 samples) for inline mini sparklines.
#[derive(Default)]
pub struct SparklineHistory {
    series: HashMap<u32, VecDeque<SparkSample>>,
}

impl SparklineHistory {
    pub fn record_samples(&mut self, samples: &[ProcessSample]) {
        const MAX_SAMPLES: usize = 36;
        let active_pids: HashSet<u32> = samples.iter().map(|s| s.pid).collect();
        self.series.retain(|pid, _| active_pids.contains(pid));
        for sample in samples {
            let disk_bps = sample
                .disk_read_bytes_per_sec
                .saturating_add(sample.disk_write_bytes_per_sec);
            let net_bps = match (sample.net_down_bytes_per_sec, sample.net_up_bytes_per_sec) {
                (Some(d), Some(u)) => d.saturating_add(u),
                _ => 0,
            };
            let entry = SparkSample {
                cpu: sample.cpu_percent,
                gpu: sample.gpu_percent,
                ram_mb: sample.ram_bytes as f32 / (1024.0 * 1024.0),
                disk_mb_s: disk_bps as f32 / 1_000_000.0,
                net_mbps: net_bps as f32 * 8.0 / 1_000_000.0,
            };
            let buf = self.series.entry(sample.pid).or_default();
            buf.push_back(entry);
            if buf.len() > MAX_SAMPLES {
                buf.pop_front();
            }
        }
    }

    fn points_for(&self, pid: u32, metric: SparkMetric) -> Vec<f32> {
        self.series
            .get(&pid)
            .map(|q| {
                q.iter()
                    .map(|s| match metric {
                        SparkMetric::Cpu => s.cpu,
                        SparkMetric::Gpu => s.gpu,
                        SparkMetric::RamMb => s.ram_mb,
                        SparkMetric::DiskMbPerSec => s.disk_mb_s,
                        SparkMetric::NetMbps => s.net_mbps,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// Destructive row-menu action requiring a second confirm click.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowMenuAction {
    EndTask,
    EndTree,
    BlockApp,
    BlockPublisher,
}

/// Persistent process list UI state.
pub struct ProcessTableState {
    pub view_mode: ViewMode,
    pub run_filter: RunStateFilter,
    pub disabled_only: bool,
    pub disabled_apps: HashSet<String>,
    pub disabled_publishers: HashSet<String>,
    /// Mapped Windows services keyed by hosting PID (populated via `ListServices`).
    pub services_by_pid: HashMap<u32, Vec<core_ipc::ServiceInfo>>,
    /// Active vs past privacy access keyed by lowercase exe name (Mic/Camera/Location).
    pub privacy_by_exe: HashMap<String, crate::apps_dir::AppActivities>,
    /// One-shot expand (`Some(true)`) or collapse (`Some(false)`) applied on next render.
    pub pending_expand_all: Option<bool>,
    pub sort_col: SortColumn,
    pub sort_asc: bool,
    pub collapsed_tree: HashSet<ProcessKey>,
    pub expanded_groups: HashSet<String>,
    pub sparklines: SparklineHistory,
    pub icon_textures: HashMap<String, Option<egui::TextureHandle>>,
    /// Optimistic Pause/Resume state per PID (`core-ipc` lacks live suspended flag).
    last_paused_pids: HashSet<u32>,
    /// Row currently hovered on the previous frame (keeps `⋯` subtle at rest without shift).
    hovered_row: Option<ProcessKey>,
    /// Destructive row-menu action waiting for a second confirmation click.
    armed_action: Option<(ProcessKey, RowMenuAction)>,
    /// Currently open row actions menu: target `(pid, start_time_ms)` and frozen viewport `Pos2`.
    open_row_menu: Option<(ProcessKey, egui::Pos2)>,
    /// Frozen display order held steady while `open_row_menu` is open.
    frozen_row_order: Vec<ProcessKey>,
}

impl Default for ProcessTableState {
    fn default() -> Self {
        Self {
            view_mode: ViewMode::Grouped,
            run_filter: RunStateFilter::Running,
            disabled_only: false,
            disabled_apps: HashSet::new(),
            disabled_publishers: HashSet::new(),
            services_by_pid: HashMap::new(),
            privacy_by_exe: HashMap::new(),
            pending_expand_all: None,
            sort_col: SortColumn::Usage,
            sort_asc: false,
            collapsed_tree: HashSet::new(),
            expanded_groups: HashSet::new(),
            sparklines: SparklineHistory::default(),
            icon_textures: HashMap::new(),
            last_paused_pids: HashSet::new(),
            hovered_row: None,
            armed_action: None,
            open_row_menu: None,
            frozen_row_order: Vec::new(),
        }
    }
}

impl ProcessTableState {
    /// Collects up to 24 unresolved local executable targets for icon extraction.
    pub fn collect_missing_icon_requests(&self, processes: &[ProcessRecord]) -> Vec<AppIconRequest> {
        let mut batch = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for p in processes {
            if !p.image_path.contains('\\') {
                continue;
            }
            let key = p.image_path.to_ascii_lowercase();
            if self.icon_textures.contains_key(&key) || !seen.insert(key) {
                continue;
            }
            batch.push(AppIconRequest {
                pid: p.pid,
                path: p.image_path.clone(),
            });
            if batch.len() >= 24 {
                break;
            }
        }
        batch
    }

    /// Uploads RGBA icon textures returned by the daemon in 100% safe Rust.
    pub fn ingest_app_icons(&mut self, ctx: &egui::Context, batch: AppIconBatch) {
        for icon in batch.icons {
            let key = icon.path.to_ascii_lowercase();
            let w = usize::from(icon.width);
            let h = usize::from(icon.height);
            if w == 0 || h == 0 || icon.rgba.len() != w * h * 4 {
                self.icon_textures.insert(key, None);
                continue;
            }
            let image = egui::ColorImage::from_rgba_unmultiplied([w, h], &icon.rgba);
            let tex = ctx.load_texture(
                format!("app_icon_{key}"),
                image,
                egui::TextureOptions::LINEAR,
            );
            self.icon_textures.insert(key, Some(tex));
        }
        for path in batch.unavailable {
            let key = path.to_ascii_lowercase();
            self.icon_textures.entry(key).or_insert(None);
        }
    }
}

/// Action requested from a row interaction.
pub enum TableEvent {
    Selected(ProcessKey),
    OpenFirewall(ProcessKey),
    MuteAlerts(String),
}

struct DisplayRow<'a> {
    record: &'a ProcessRecord,
    key: ProcessKey,
    name: &'a str,
    depth: usize,
    has_children: bool,
    is_collapsed: bool,
    group_key: Option<String>,
    group_count: usize,
    cpu_percent: f32,
    gpu_percent: f32,
    est_power_mw: Option<f32>,
    ram_bytes: u64,
    disk_bytes_per_sec: Option<u64>,
    disk_read_bps: Option<u64>,
    disk_write_bps: Option<u64>,
    net_bytes_per_sec: Option<u64>,
    net_down_bps: Option<u64>,
    net_up_bps: Option<u64>,
    has_sample: bool,
    is_suspended: bool,
    fw_mode: FirewallMode,
    fw_rule: Option<&'a AppRule>,
    ecoqos: bool,
    is_disabled: bool,
    is_system: bool,
    protected: bool,
}

pub(crate) fn clean_publisher_label(publisher: Option<&str>) -> Option<&str> {
    publisher
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "_")
}

/// Normalizes an executable path or filename to a lowercase bare name for
/// consistent IFEO disabled-state lookup across `Apps`, `Monitor`, and `Inspector`.
pub(crate) fn is_app_ifeo_blocked(exe_or_path: &str, disabled_apps: &HashSet<String>) -> bool {
    let key = process_name(exe_or_path).trim().to_ascii_lowercase();
    !key.is_empty() && disabled_apps.contains(&key)
}

/// Parses stdout from `reg query "HKLM\...\Image File Execution Options" /s /v Debugger`
/// and returns lowercase `.exe` basenames blocked by Garud's `cmd.exe /c exit` marker.
pub(crate) fn parse_garud_ifeo_blocks(reg_stdout: &str) -> HashSet<String> {
    let mut blocked = HashSet::new();
    let mut current_exe: Option<String> = None;
    for raw_line in reg_stdout.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line
            .to_ascii_uppercase()
            .starts_with("HKEY_LOCAL_MACHINE\\")
        {
            let name = process_name(line).trim().to_ascii_lowercase();
            current_exe = (name.ends_with(".exe") && name.len() >= 5).then_some(name);
            continue;
        }
        if line.to_ascii_lowercase().starts_with("debugger") {
            let norm = line.to_ascii_lowercase().replace('/', "\\");
            let collapsed = norm.split_whitespace().collect::<Vec<_>>().join(" ");
            if collapsed.ends_with("cmd.exe \\c exit") {
                if let Some(exe) = current_exe.take() {
                    blocked.insert(exe);
                }
            }
        }
    }
    blocked
}

/// Read-only safe scan of Garud-owned IFEO launch blocks in HKLM (zero `unsafe`,
/// zero protocol bump, `CREATE_NO_WINDOW`).
pub(crate) fn scan_garud_ifeo_blocks() -> HashSet<String> {
    let mut cmd = std::process::Command::new("reg");
    cmd.args([
        "query",
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
        "/s",
        "/v",
        "Debugger",
    ]);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let Ok(out) = cmd.output() else {
        return HashSet::new();
    };
    parse_garud_ifeo_blocks(&String::from_utf8_lossy(&out.stdout))
}

fn is_record_disabled(record: &ProcessRecord, state: &ProcessTableState) -> bool {
    if is_app_ifeo_blocked(&record.image_path, &state.disabled_apps) {
        return true;
    }
    if let Some(pub_name) = clean_publisher_label(record.publisher.as_deref()) {
        if state
            .disabled_publishers
            .contains(&pub_name.to_ascii_lowercase())
        {
            return true;
        }
    }
    false
}

fn matches_run_state(
    record: &ProcessRecord,
    run_filter: RunStateFilter,
    show_historical_both: bool,
) -> bool {
    if show_historical_both {
        return true;
    }
    match run_filter {
        RunStateFilter::Running => record.end_time_ms.is_none(),
        RunStateFilter::Exited => record.end_time_ms.is_some(),
    }
}

/// Extracts the executable filename from a full image path.
pub fn process_name(image_path: &str) -> &str {
    image_path
        .rsplit(['\\', '/'])
        .next()
        .filter(|segment| !segment.is_empty())
        .unwrap_or(image_path)
}

/// Returns a 1–2 character monogram from an executable or app name.
pub fn monogram_initials(name: &str) -> String {
    let stem = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"))
        .unwrap_or(name);
    let mut chars = stem.chars().filter(|c| c.is_ascii_alphanumeric());
    let first = chars.next().map(|c| c.to_ascii_uppercase());
    let second = chars.next().map(|c| c.to_ascii_uppercase());
    match (first, second) {
        (Some(a), Some(b)) => format!("{a}{b}"),
        (Some(a), None) => format!("{a}"),
        _ => "?".to_string(),
    }
}

/// Finds the enabled firewall rule matching `app_path` (case-insensitive).
pub fn matching_rule<'a>(rules: &'a RuleSet, app_path: &str) -> Option<&'a AppRule> {
    rules
        .rules
        .iter()
        .find(|rule| rule.enabled && rule.app_path.eq_ignore_ascii_case(app_path))
}

/// Derives a stable rule ID for a process executable path.
pub fn rule_id_for_path(app_path: &str) -> String {
    let sanitized: String = process_name(app_path)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let mut hash: u32 = 2166136261;
    for b in app_path.as_bytes() {
        hash ^= *b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    format!("ui_{sanitized}_{hash:08x}")
}

pub fn firewall_mode_label(mode: FirewallMode) -> &'static str {
    match mode {
        FirewallMode::AllowAll => "Allow All",
        FirewallMode::BlockInternet => "Block Internet",
        FirewallMode::LanOnly => "Local Only",
        FirewallMode::BlockRemoteEndpoint => "Block Specific",
    }
}

fn is_system_pid_or_protected(record: &ProcessRecord) -> bool {
    let name = process_name(&record.image_path);
    record.pid == 0
        || record.pid == 4
        || is_protected_process(&record.image_path)
        || name.eq_ignore_ascii_case("Secure System")
        || name.eq_ignore_ascii_case("Registry")
        || name.eq_ignore_ascii_case("Memory Compression")
        || name.eq_ignore_ascii_case("[System Process]")
        || name.eq_ignore_ascii_case("System Process")
        || name.eq_ignore_ascii_case("Idle")
        || name.eq_ignore_ascii_case("System Idle Process")
}

fn active_spark_metric(sort_col: SortColumn, tab: MetricTab) -> SparkMetric {
    match sort_col {
        SortColumn::Ram => SparkMetric::RamMb,
        SortColumn::Disk => SparkMetric::DiskMbPerSec,
        SortColumn::Net => SparkMetric::NetMbps,
        SortColumn::Usage => match tab {
            MetricTab::Memory => SparkMetric::RamMb,
            MetricTab::Gpu | MetricTab::GpuAdapter(_) => SparkMetric::Gpu,
            MetricTab::Disk => SparkMetric::DiskMbPerSec,
            MetricTab::Net => SparkMetric::NetMbps,
            _ => SparkMetric::Cpu,
        },
        SortColumn::Name | SortColumn::Pid => SparkMetric::Cpu,
    }
}

/// Renders the elevated borderless process list with Apps / Full Tree switcher.
#[allow(clippy::too_many_arguments)]
pub fn render_process_table(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut ProcessTableState,
    metric_tab: MetricTab,
    processes: &[ProcessRecord],
    samples: &[ProcessSample],
    rules: &RuleSet,
    auto_rules: &[AutoRule],
    ram_total_bytes: u64,
    search: &mut String,
    search_expanded: &mut bool,
    historical_label: Option<&str>,
    selected: Option<ProcessKey>,
    background: &Background,
    show_header: bool,
) -> Option<TableEvent> {
    let mut event_out: Option<TableEvent> = None;

    let frame_resp = theme
        .card_frame(egui::Margin::symmetric(12, 10))
        .show(ui, |ui| {
            if show_header {
                let header_w = ui.available_width();
                let count_text = if let Some(label) = historical_label {
                    format!("{} seen · {label}", processes.len())
                } else {
                    format!("{} active", samples.len())
                };
                let count_color = if historical_label.is_some() {
                    theme.chart.med_a
                } else {
                    theme.palette.text_secondary
                };

                if header_w >= 560.0 {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Running Apps")
                                .size(15.0)
                                .color(theme.palette.text)
                                .strong(),
                        );
                        ui.add_space(6.0);
                        motion::segmented_pills(
                            ui,
                            theme,
                            "view_mode_pills",
                            &mut state.view_mode,
                            &[
                                ("Apps", ViewMode::Grouped),
                                ("Publisher", ViewMode::Publisher),
                                ("Full Tree", ViewMode::Tree),
                            ],
                        );
                        ui.add_space(6.0);
                        // Reserve room for the right-aligned count label so the expanded
                        // search pill never overlaps `<N> active`.
                        let count_w = ui
                            .painter()
                            .layout_no_wrap(
                                count_text.clone(),
                                egui::FontId::proportional(12.5),
                                count_color,
                            )
                            .size()
                            .x;
                        let search_budget = (ui.available_width() - count_w - 14.0).max(30.0);
                        ui.allocate_ui_with_layout(
                            egui::vec2(search_budget, 26.0),
                            egui::Layout::left_to_right(egui::Align::Center),
                            |ui| {
                                motion::search_expand(
                                    ui,
                                    theme,
                                    search,
                                    search_expanded,
                                    "Filter apps…",
                                );
                            },
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new(count_text)
                                    .size(12.5)
                                    .color(count_color),
                            );
                        });
                    });
                } else {
                    ui.horizontal(|ui| {
                        ui.label(
                            egui::RichText::new("Running Apps")
                                .size(15.0)
                                .color(theme.palette.text)
                                .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                egui::RichText::new(count_text)
                                    .size(12.5)
                                    .color(count_color),
                            );
                        });
                    });
                    ui.add_space(4.0);
                    ui.horizontal_wrapped(|ui| {
                        motion::segmented_pills(
                            ui,
                            theme,
                            "view_mode_pills",
                            &mut state.view_mode,
                            &[
                                ("Apps", ViewMode::Grouped),
                                ("Publisher", ViewMode::Publisher),
                                ("Full Tree", ViewMode::Tree),
                            ],
                        );
                        ui.add_space(6.0);
                        motion::search_expand(ui, theme, search, search_expanded, "Filter apps…");
                    });
                }
            }

            if processes.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    egui::RichText::new("Waiting for background service data…")
                        .size(13.0)
                        .color(theme.palette.text_secondary),
                );
                return;
            }

            let sample_by_pid: HashMap<u32, &ProcessSample> =
                samples.iter().map(|s| (s.pid, s)).collect();
            let search_lc = search.trim().to_lowercase();
            let show_historical_both = show_header && historical_label.is_some();
            if let Some(expand_all) = state.pending_expand_all.take() {
                if !expand_all {
                    match state.view_mode {
                        ViewMode::Publisher => {
                            state.expanded_groups.retain(|k| !k.starts_with("pub:"));
                        }
                        ViewMode::Grouped => {
                            state.expanded_groups.retain(|k| k.starts_with("pub:"));
                        }
                        ViewMode::Tree => {
                            for p in processes {
                                state.collapsed_tree.insert((p.pid, p.start_time_ms));
                            }
                        }
                    }
                } else {
                    match state.view_mode {
                        ViewMode::Publisher => {
                            for p in processes {
                                let label = clean_publisher_label(p.publisher.as_deref())
                                    .unwrap_or("Unsigned / Unknown");
                                state
                                    .expanded_groups
                                    .insert(format!("pub:{}", label.to_ascii_lowercase()));
                            }
                        }
                        ViewMode::Grouped => {
                            for p in processes {
                                state
                                    .expanded_groups
                                    .insert(process_name(&p.image_path).to_ascii_lowercase());
                            }
                        }
                        ViewMode::Tree => {
                            state.collapsed_tree.clear();
                        }
                    }
                }
            }
            let mut rows = match state.view_mode {
                ViewMode::Grouped => build_grouped_rows(
                    processes,
                    &sample_by_pid,
                    rules,
                    auto_rules,
                    &search_lc,
                    metric_tab,
                    state,
                    show_historical_both,
                ),
                ViewMode::Publisher => build_publisher_rows(
                    processes,
                    &sample_by_pid,
                    rules,
                    auto_rules,
                    &search_lc,
                    metric_tab,
                    state,
                    show_historical_both,
                ),
                ViewMode::Tree => build_tree_rows(
                    processes,
                    &sample_by_pid,
                    rules,
                    auto_rules,
                    &search_lc,
                    metric_tab,
                    state,
                    show_historical_both,
                ),
            };
            if rows.is_empty() {
                ui.add_space(10.0);
                let msg = if state.disabled_only {
                    "No disabled (blocked from launching) apps match this view. Blocks confirmed from Garud appear here."
                } else if state.run_filter == RunStateFilter::Exited && !show_historical_both {
                    "No exited processes recorded yet in this view."
                } else {
                    "No processes match your current filters."
                };
                ui.label(
                    egui::RichText::new(msg)
                        .size(12.5)
                        .color(theme.palette.text_secondary),
                );
                return;
            }
            // Keep displayed row order steady while the row-actions menu is open
            // so the target row stays parked beneath the pointer.
            if state.open_row_menu.is_some() && !state.frozen_row_order.is_empty() {
                apply_frozen_row_order(&mut rows, &state.frozen_row_order);
            } else if state.open_row_menu.is_none() && !state.frozen_row_order.is_empty() {
                state.frozen_row_order.clear();
            }
            let viewport_rect = ui.ctx().content_rect();
            let row_order_snapshot: Vec<ProcessKey> = rows.iter().map(|r| r.key).collect();
            let mut menu_opened_this_frame = false;
            let mut next_open_menu = state.open_row_menu;

            let spark_metric = active_spark_metric(state.sort_col, metric_tab);
            let reference_ceiling = visible_reference_ceiling(&rows, spark_metric);

            ui.add_space(6.0);
            let avail_w = ui.available_width();
            let full_wide = avail_w >= 1120.0;
            let show_ram = avail_w >= 720.0;
            let show_spark = avail_w >= 540.0;
            let min_table_w = if full_wide {
                928.0
            } else if show_ram {
                568.0
            } else if show_spark {
                473.0
            } else {
                388.0
            };
            let scroll_h = ui.available_height().max(220.0);
            let mut toggle_tree: Option<ProcessKey> = None;
            let mut toggle_group: Option<String> = None;
            let prev_hovered_row = state.hovered_row;
            let mut next_hovered_row: Option<ProcessKey> = None;

            let mut render_table_inner = |ui: &mut egui::Ui| {
                let table_ctx = ui.ctx().clone();
                // Use egui_extras' built-in row_stroke/header_stroke between outer cell rects
                // so dividers sit cleanly between rows and never cut across row 0 (e.g. brave.exe).
                let table_style = &mut ui.visuals_mut().table;
                table_style.header_stroke = egui::Stroke::new(1.0, theme.row_divider());
                table_style.row_stroke = egui::Stroke::new(1.0, theme.row_divider());
                table_style.column_stroke = egui::Stroke::NONE;
                table_style.outer_stroke = egui::Stroke::NONE;
                table_style.cell_margin = egui::Margin::symmetric(6, 3);

                let mut builder = TableBuilder::new(ui)
                    .striped(false)
                    .resizable(false)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .sense(egui::Sense::click())
                    .max_scroll_height(scroll_h)
                    .column(Column::initial(28.0).clip(false)) // Quick actions `⋯` button (far left)
                    .column(Column::remainder().at_least(165.0).clip(true)); // App + subtle path/publisher

                if full_wide {
                    builder = builder
                        .column(Column::initial(54.0).clip(true)) // PID
                        .column(Column::initial(74.0).clip(true)) // RAM
                        .column(Column::initial(78.0).clip(true)) // Disk
                        .column(Column::initial(80.0).clip(true)); // Net
                } else if show_ram {
                    builder = builder.column(Column::initial(72.0).clip(true)); // RAM
                }
                if show_spark {
                    builder = builder.column(Column::initial(84.0).clip(true)); // Sparkline
                }
                builder = builder
                    .column(Column::initial(82.0).clip(true)) // Right-aligned primary chip
                    .column(Column::initial(100.0).clip(true)); // Network Access menu (flush right)

                builder
                    .header(26.0, |mut header| {
                        header.col(|_ui| {}); // Aligned 28 px slot for `⋯`
                        flat_sort_header(&mut header, theme, state, SortColumn::Name, "App");
                        if full_wide {
                            flat_sort_header(&mut header, theme, state, SortColumn::Pid, "PID");
                            flat_sort_header(&mut header, theme, state, SortColumn::Ram, "RAM");
                            flat_sort_header(&mut header, theme, state, SortColumn::Disk, "Disk");
                            flat_sort_header(&mut header, theme, state, SortColumn::Net, "Net");
                        } else if show_ram {
                            flat_sort_header(&mut header, theme, state, SortColumn::Ram, "RAM");
                        }
                        if show_spark {
                            header.col(|ui| {
                                ui.label(
                                    egui::RichText::new("Trend")
                                        .size(12.5)
                                        .color(theme.palette.text_secondary),
                                );
                            });
                        }
                        let usage_label = match metric_tab {
                            MetricTab::Memory => "Memory",
                            MetricTab::Gpu | MetricTab::GpuAdapter(_) => "GPU",
                            MetricTab::Disk => "Disk",
                            MetricTab::Net => "Net",
                            MetricTab::Processes => "Count",
                            _ => "CPU",
                        };
                        flat_sort_header(&mut header, theme, state, SortColumn::Usage, usage_label);
                        header.col(|ui| {
                            ui.label(
                                egui::RichText::new("Access")
                                    .size(12.5)
                                    .color(theme.palette.text_secondary),
                            );
                        });
                    })
                    .body(|body| {
                        body.rows(32.0, rows.len(), |mut row| {
                            let row_idx = row.index();
                            let item = &rows[row_idx];
                            let is_selected = selected == Some(item.key);
                            let is_idle = item.has_sample
                                && item.cpu_percent < 0.05
                                && item.gpu_percent < 0.05;
                            row.set_selected(is_selected);

                            let mut fw_menu_interacted = false;
                            let mut actions_trig_clicked = false;
                            let mut actions_trig_rect = egui::Rect::NOTHING;

                            // Col 0: Far-left quick-actions `⋯` column (subtle at rest, clear on hover).
                            row.col(|ui| {
                                let (btn_rect, trig_resp) = ui.allocate_exact_size(
                                    egui::vec2(22.0, 22.0),
                                    egui::Sense::click(),
                                );
                                actions_trig_rect = btn_rect;
                                let is_open = next_open_menu
                                    .is_some_and(|(k, _)| k == item.key);
                                let show_bright = prev_hovered_row == Some(item.key)
                                    || trig_resp.hovered()
                                    || is_open;
                                if trig_resp.hovered() || is_open {
                                    ui.painter().rect_filled(
                                        btn_rect,
                                        egui::CornerRadius::same(6),
                                        theme.hover_fill(),
                                    );
                                }
                                let dot_color = if show_bright {
                                    theme.palette.text
                                } else {
                                    theme.palette.text_secondary.gamma_multiply(0.35)
                                };
                                let cy = btn_rect.center().y;
                                let cx = btn_rect.center().x;
                                for dx in [-4.5_f32, 0.0, 4.5] {
                                    ui.painter()
                                        .circle_filled(egui::pos2(cx + dx, cy), 1.35, dot_color);
                                }
                                if trig_resp.on_hover_text("Actions").clicked() {
                                    actions_trig_clicked = true;
                                    if is_open {
                                        next_open_menu = None;
                                        state.armed_action = None;
                                        state.frozen_row_order.clear();
                                    } else {
                                        let raw_pos = btn_rect.left_bottom() + egui::vec2(0.0, 2.0);
                                        let clamped = clamp_menu_anchor(
                                            raw_pos,
                                            ROW_MENU_EST_SIZE,
                                            viewport_rect,
                                        );
                                        next_open_menu = Some((item.key, clamped));
                                        state.armed_action = None;
                                        state.frozen_row_order = row_order_snapshot.clone();
                                        menu_opened_this_frame = true;
                                    }
                                }
                            });

                            // Col 1: Icon/Glyph + App Name + ×N + quiet status + subtle path/publisher when wide
                            row.col(|ui| {
                                ui.horizontal(|ui| {
                                    if item.depth > 0 {
                                        ui.add_space((item.depth.min(6) * 14) as f32);
                                    }
                                    if item.has_children {
                                        let glyph = if item.is_collapsed { "▸" } else { "▾" };
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    egui::RichText::new(glyph)
                                                        .size(12.5)
                                                        .color(theme.palette.text_secondary),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            if let Some(gkey) = &item.group_key {
                                                toggle_group = Some(gkey.clone());
                                            } else {
                                                toggle_tree = Some(item.key);
                                            }
                                        }
                                    }

                                    paint_app_badge(
                                        ui,
                                        theme,
                                        &state.icon_textures,
                                        &item.record.image_path,
                                        item.name,
                                        is_idle,
                                    );

                                    let name_color = if item.record.end_time_ms.is_some() || is_idle
                                    {
                                        theme.idle_text()
                                    } else {
                                        theme.palette.text
                                    };
                                    let tip = format!(
                                        "{}\nPID {} · Click to inspect",
                                        item.record.image_path, item.record.pid
                                    );
                                    ui.label(
                                        egui::RichText::new(item.name)
                                            .size(13.5)
                                            .color(name_color),
                                    )
                                    .on_hover_text(tip);

                                    if item.group_count > 1 {
                                        ui.label(
                                            egui::RichText::new(format!("×{}", item.group_count))
                                                .size(12.0)
                                                .color(theme.palette.text_secondary),
                                        );
                                    }
                                    if item.is_disabled {
                                        theme.status_pill(ui, StatusPillKind::Blocked);
                                    }
                                    if let Some(act) = state
                                        .privacy_by_exe
                                        .get(&item.name.to_ascii_lowercase())
                                        .copied()
                                        .filter(|a| a.has_any_privacy())
                                    {
                                        for (present, icon, st, label) in [
                                            (act.camera, crate::icons::Icon::Camera, act.camera_state, "Camera"),
                                            (act.mic, crate::icons::Icon::Mic, act.mic_state, "Microphone"),
                                            (act.location, crate::icons::Icon::Location, act.location_state, "Location"),
                                        ] {
                                            if !present {
                                                continue;
                                            }
                                            let (ir, ir_resp) = ui.allocate_exact_size(
                                                egui::vec2(16.0, 16.0),
                                                egui::Sense::hover(),
                                            );
                                            let col = crate::apps_dir::privacy_icon_color(theme, icon, st.active);
                                            if st.active {
                                                ui.painter().rect_filled(
                                                    ir.expand(1.5),
                                                    egui::CornerRadius::same(4),
                                                    col.gamma_multiply(0.18),
                                                );
                                                ui.painter().rect_stroke(
                                                    ir.expand(1.5),
                                                    egui::CornerRadius::same(4),
                                                    egui::Stroke::new(1.0, col.gamma_multiply(0.55)),
                                                    egui::StrokeKind::Inside,
                                                );
                                            }
                                            crate::icons::paint_icon(
                                                ui.painter(),
                                                ir,
                                                icon,
                                                col,
                                                if st.active { 1.6 } else { 1.3 },
                                            );
                                            ir_resp.on_hover_text(
                                                crate::apps_dir::format_privacy_tooltip(label, st),
                                            );
                                        }
                                    }
                                    if let Some(svcs) =
                                        state.services_by_pid.get(&item.record.pid)
                                    {
                                        if !svcs.is_empty() && item.group_count == 1 {
                                            let lbl = if svcs.len() == 1 {
                                                svcs[0].name.clone()
                                            } else {
                                                format!("{} svc", svcs.len())
                                            };
                                            let tip = svcs
                                                .iter()
                                                .map(|s| format!("{} — {} ({})", s.name, s.display_name, s.state))
                                                .collect::<Vec<_>>()
                                                .join("\n");
                                            egui::Frame::NONE
                                                .fill(theme.palette.accent.gamma_multiply(0.14))
                                                .corner_radius(egui::CornerRadius::same(6))
                                                .inner_margin(egui::Margin::symmetric(5, 1))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        egui::RichText::new(lbl)
                                                            .size(crate::theme::type_scale::MICRO)
                                                            .color(theme.palette.accent),
                                                    )
                                                    .on_hover_text(tip);
                                                });
                                        }
                                    }

                                    if let Some(end_ms) = item.record.end_time_ms {
                                        let exit_clock = crate::lanes::format_local_clock(
                                            end_ms as f64 / 1000.0,
                                            true,
                                        );
                                        let badge = match item.record.exit_code {
                                            Some(code) => format!("Exited {exit_clock} ({code})"),
                                            None => format!("Exited {exit_clock}"),
                                        };
                                        let bg = theme.palette.text_secondary.gamma_multiply(0.14);
                                        egui::Frame::NONE
                                            .fill(bg)
                                            .corner_radius(egui::CornerRadius::same(6))
                                            .inner_margin(egui::Margin::symmetric(5, 1))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    egui::RichText::new(badge)
                                                        .size(crate::theme::type_scale::MICRO)
                                                        .color(theme.palette.text_secondary),
                                                );
                                            });
                                    }

                                    if item.record.pid == 0 || item.record.pid == 4 || item.is_system
                                    {
                                        theme.status_pill(ui, StatusPillKind::System);
                                    } else {
                                        match item.record.signature {
                                            SignatureStatus::Verified => {
                                                theme.verified_dot(
                                                    ui,
                                                    item.record.publisher.as_deref(),
                                                );
                                            }
                                            SignatureStatus::Unsigned => {
                                                theme.status_pill(ui, StatusPillKind::Unknown);
                                            }
                                            SignatureStatus::Invalid => {
                                                theme.status_pill(ui, StatusPillKind::Blocked);
                                            }
                                        }
                                    }

                                    match item.fw_mode {
                                        FirewallMode::LanOnly => {
                                            theme.status_pill(ui, StatusPillKind::LanOnly)
                                        }
                                        FirewallMode::BlockInternet
                                        | FirewallMode::BlockRemoteEndpoint => {
                                            theme.status_pill(ui, StatusPillKind::Blocked)
                                        }
                                        FirewallMode::AllowAll => {}
                                    }

                                    // Fill wide middle space gracefully with muted publisher or folder hint.
                                    if full_wide && ui.available_width() > 90.0 {
                                        let subtext = item
                                            .record
                                            .publisher
                                            .as_deref()
                                            .map(str::trim)
                                            .filter(|p| !p.is_empty() && *p != "_")
                                            .unwrap_or_else(|| {
                                                parent_folder_hint(&item.record.image_path)
                                            });
                                        if !subtext.is_empty() && subtext != "_" {
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(subtext)
                                                        .size(11.5)
                                                        .color(
                                                            theme
                                                                .palette
                                                                .text_secondary
                                                                .gamma_multiply(0.65),
                                                        ),
                                                )
                                                .truncate(),
                                            );
                                        }
                                    }
                                });
                            });

                            if full_wide {
                                row.col(|ui| {
                                    ui.label(
                                        egui::RichText::new(item.record.pid.to_string())
                                            .monospace()
                                            .size(12.5)
                                            .color(theme.palette.text_secondary),
                                    );
                                });
                            }

                            if show_ram {
                                row.col(|ui| {
                                    let text = if item.has_sample && item.ram_bytes > 0 {
                                        format_ram(item.ram_bytes)
                                    } else {
                                        "—".to_string()
                                    };
                                    let color = if is_idle {
                                        theme.palette.text_secondary.gamma_multiply(0.65)
                                    } else {
                                        theme.palette.text_secondary
                                    };
                                    ui.label(
                                        egui::RichText::new(text)
                                            .monospace()
                                            .size(12.5)
                                            .color(color),
                                    );
                                });
                            }

                            if full_wide {
                                row.col(|ui| {
                                    let text = item
                                        .disk_bytes_per_sec
                                        .map(|bps| {
                                            format!("{:.1} MB/s", bps as f64 / 1_000_000.0)
                                        })
                                        .unwrap_or_else(|| "—".to_string());
                                    let tip = match (item.disk_read_bps, item.disk_write_bps) {
                                        (Some(r), Some(w)) => format!(
                                            "Read: {:.2} MB/s\nWrite: {:.2} MB/s",
                                            r as f64 / 1_000_000.0,
                                            w as f64 / 1_000_000.0
                                        ),
                                        _ => "Combined Read + Write (paused snapshot)".to_string(),
                                    };
                                    ui.label(
                                        egui::RichText::new(text)
                                            .monospace()
                                            .size(12.5)
                                            .color(theme.palette.text_secondary),
                                    )
                                    .on_hover_text(tip);
                                });
                                row.col(|ui| {
                                    let text = item
                                        .net_bytes_per_sec
                                        .map(|bps| {
                                            format!("{:.1} Mbps", bps as f64 * 8.0 / 1_000_000.0)
                                        })
                                        .unwrap_or_else(|| "—".to_string());
                                    let tip = match (item.net_down_bps, item.net_up_bps) {
                                        (Some(d), Some(u)) => format!(
                                            "Down: {:.2} Mbps\nUp: {:.2} Mbps",
                                            d as f64 * 8.0 / 1_000_000.0,
                                            u as f64 * 8.0 / 1_000_000.0
                                        ),
                                        _ => "Combined Down + Up (paused snapshot)".to_string(),
                                    };
                                    ui.label(
                                        egui::RichText::new(text)
                                            .monospace()
                                            .size(12.5)
                                            .color(theme.palette.text_secondary),
                                    )
                                    .on_hover_text(tip);
                                });
                            }

                            if show_spark {
                                row.col(|ui| {
                                    if historical_label.is_some() {
                                        ui.label(
                                            egui::RichText::new("—")
                                                .monospace()
                                                .size(12.5)
                                                .color(theme.palette.text_secondary.gamma_multiply(0.55)),
                                        )
                                        .on_hover_text("Live trend hidden while paused on a historical timestamp");
                                    } else {
                                        let pts = state
                                            .sparklines
                                            .points_for(item.record.pid, spark_metric);
                                        paint_mini_sparkline(
                                            ui,
                                            theme,
                                            &pts,
                                            reference_ceiling,
                                            spark_metric,
                                            is_idle,
                                        );
                                    }
                                });
                            }

                            row.col(|ui| {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        paint_metric_chip(
                                            ui,
                                            theme,
                                            metric_tab,
                                            item,
                                            ram_total_bytes,
                                            is_idle,
                                        );
                                    },
                                );
                            });

                            row.col(|ui| {
                                if item.protected {
                                    ui.label(
                                        egui::RichText::new("Protected")
                                            .size(12.0)
                                            .color(
                                                theme.palette.text_secondary.gamma_multiply(0.7),
                                            ),
                                    )
                                    .on_hover_text("Essential Windows process cannot be blocked.");
                                } else {
                                    let mut chosen = item.fw_mode;
                                    let is_default_allow = item.fw_mode == FirewallMode::AllowAll;
                                    // Use a row-index-independent popup Id so live 500ms/1s
                                    // sorting never changes the Id while the dropdown is open.
                                    let popup_id = egui::Id::unique((
                                        "garud_fw_mode_menu",
                                        item.record.pid,
                                        item.record.start_time_ms,
                                    ));
                                    let btn_fill = if is_default_allow {
                                        egui::Color32::TRANSPARENT
                                    } else {
                                        theme.pill_track()
                                    };
                                    let btn_color = if is_default_allow {
                                        theme.palette.text_secondary.gamma_multiply(0.8)
                                    } else {
                                        theme.palette.text
                                    };
                                    let mut trigger_btn = egui::Button::new(
                                        egui::RichText::new(format!(
                                            "{} ▾",
                                            firewall_mode_label(item.fw_mode)
                                        ))
                                        .size(12.5)
                                        .color(btn_color),
                                    )
                                    .fill(btn_fill)
                                    .stroke(egui::Stroke::NONE)
                                    .corner_radius(egui::CornerRadius::same(12));
                                    if !is_default_allow {
                                        trigger_btn = trigger_btn.min_size(egui::vec2(0.0, 28.0));
                                    }
                                    let trigger = ui.add(trigger_btn);
                                    if trigger.clicked() {
                                        fw_menu_interacted = true;
                                    }
                                    let is_open = egui::Popup::is_id_open(ui.ctx(), popup_id);
                                    let anim_t = ui.ctx().animate_bool_with_time_and_easing(
                                        popup_id.with("menu_anim"),
                                        is_open,
                                        0.14,
                                        egui::emath::easing::cubic_out,
                                    );
                                    if (is_open && anim_t < 0.99) || (!is_open && anim_t > 0.01) {
                                        ui.ctx().request_repaint();
                                    }
                                    let menu_frame = egui::Frame::NONE
                                        .fill(theme.palette.tokens.elevated)
                                        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                                        .corner_radius(theme.palette.tokens.radius)
                                        .inner_margin(egui::Margin::same(6));
                                    let menu_out = egui::Popup::menu(&trigger)
                                        .id(popup_id)
                                        .gap(4.0 + (1.0 - anim_t) * 4.0)
                                        .frame(menu_frame)
                                        .show(|ui| {
                                            ui.multiply_opacity(anim_t.clamp(0.15, 1.0));
                                            let mut picked = None;
                                            for candidate in [
                                                FirewallMode::AllowAll,
                                                FirewallMode::BlockInternet,
                                                FirewallMode::LanOnly,
                                                FirewallMode::BlockRemoteEndpoint,
                                            ] {
                                                if ui
                                                    .selectable_label(
                                                        item.fw_mode == candidate,
                                                        firewall_mode_label(candidate),
                                                    )
                                                    .clicked()
                                                {
                                                    picked = Some(candidate);
                                                    ui.close();
                                                }
                                            }
                                            picked
                                        })
                                        .map(|inner| inner.inner);
                                    if let Some(Some(new_mode)) = menu_out {
                                        chosen = new_mode;
                                        fw_menu_interacted = true;
                                    }
                                    if chosen != item.fw_mode {
                                        let existing_any = rules.rules.iter().find(|r| {
                                            r.app_path.eq_ignore_ascii_case(&item.record.image_path)
                                        });
                                        if chosen == FirewallMode::AllowAll {
                                            if let Some(rule) = item.fw_rule.or(existing_any) {
                                                background.send(UiCommand::DeleteAppRule {
                                                    id: rule.id.clone(),
                                                });
                                            }
                                        } else if chosen == FirewallMode::BlockRemoteEndpoint
                                            && existing_any.is_none_or(|r| r.blocked.is_empty())
                                        {
                                            event_out = Some(TableEvent::OpenFirewall(item.key));
                                        } else {
                                            let new_rule = AppRule {
                                                id: existing_any
                                                    .map(|r| r.id.clone())
                                                    .unwrap_or_else(|| {
                                                        rule_id_for_path(&item.record.image_path)
                                                    }),
                                                app_path: item.record.image_path.clone(),
                                                publisher: item.record.publisher.clone(),
                                                mode: chosen,
                                                blocked: existing_any
                                                    .map(|r| r.blocked.clone())
                                                    .unwrap_or_default(),
                                                enabled: true,
                                                match_publisher: existing_any
                                                    .is_some_and(|r| r.match_publisher),
                                            };
                                            background
                                                .send(UiCommand::SetAppRule(Box::new(new_rule)));
                                        }
                                    }
                                }
                            });

                            let row_resp = row.response();
                            if row_resp.hovered() {
                                next_hovered_row = Some(item.key);
                            }
                            if row_resp.secondary_clicked() {
                                let raw_pos = table_ctx
                                    .input(|i| i.pointer.interact_pos())
                                    .unwrap_or_else(|| actions_trig_rect.left_bottom());
                                let clamped =
                                    clamp_menu_anchor(raw_pos, ROW_MENU_EST_SIZE, viewport_rect);
                                next_open_menu = Some((item.key, clamped));
                                state.armed_action = None;
                                state.frozen_row_order = row_order_snapshot.clone();
                                menu_opened_this_frame = true;
                            }

                            if row_resp.clicked()
                                && !fw_menu_interacted
                                && !actions_trig_clicked
                                && state.open_row_menu.is_none()
                                && !menu_opened_this_frame
                                && event_out.is_none()
                            {
                                event_out = Some(TableEvent::Selected(item.key));
                            }
                        });
                    });
            };

            if avail_w < min_table_w {
                egui::ScrollArea::horizontal()
                    .id_salt("process_table_hscroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_min_width(min_table_w);
                        render_table_inner(ui);
                    });
            } else {
                render_table_inner(ui);
            }
            state.hovered_row = next_hovered_row;
            state.open_row_menu = next_open_menu;

            // Render the shared row-actions menu ONCE outside the row loop at the
            // frozen viewport Pos2 so live sorting/scrolling never moves it.
            if let Some((target_key, frozen_pos)) = state.open_row_menu {
                let mut close_menu = false;
                if let Some(target_row) = rows.iter().find(|r| r.key == target_key) {
                    let menu_frame = egui::Frame::NONE
                        .fill(theme.palette.tokens.elevated)
                        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                        .corner_radius(theme.palette.tokens.radius)
                        .inner_margin(egui::Margin::same(6));
                    let area_resp = egui::Area::new(egui::Id::unique("garud_row_actions_area"))
                        .order(egui::Order::Foreground)
                        .fixed_pos(frozen_pos)
                        .constrain(true)
                        .show(ui.ctx(), |ui| {
                            menu_frame
                                .show(ui, |ui| {
                                    render_row_actions_menu(
                                        ui,
                                        theme,
                                        state,
                                        target_row,
                                        background,
                                        &mut event_out,
                                    )
                                })
                                .inner
                        });
                    if area_resp.inner {
                        close_menu = true;
                    } else if !menu_opened_this_frame {
                        let esc = ui.ctx().input(|i| i.key_pressed(egui::Key::Escape));
                        let outside_click = ui.ctx().input(|i| i.pointer.any_click())
                            && !ui
                                .ctx()
                                .input(|i| i.pointer.interact_pos())
                                .is_some_and(|p| area_resp.response.rect.expand(2.0).contains(p));
                        if esc || outside_click {
                            close_menu = true;
                        }
                    }
                } else {
                    // Target process exited or was filtered out while open.
                    close_menu = true;
                }
                if close_menu {
                    state.open_row_menu = None;
                    state.armed_action = None;
                    state.frozen_row_order.clear();
                }
            }

            if let Some(key) = toggle_tree {
                if !state.collapsed_tree.remove(&key) {
                    state.collapsed_tree.insert(key);
                }
            }
            if let Some(gkey) = toggle_group {
                if !state.expanded_groups.remove(&gkey) {
                    state.expanded_groups.insert(gkey);
                }
            }
        });

    theme.paint_card_highlight(ui.painter(), frame_resp.response.rect);
    event_out
}

fn row_can_control(item: &DisplayRow<'_>) -> bool {
    !item.protected && !item.is_system && item.record.end_time_ms.is_none()
}

/// Two-click confirmation state transition for destructive row-menu actions.
/// Returns `true` when the caller should execute the action.
fn confirm_arm_step(
    armed: &mut Option<(ProcessKey, RowMenuAction)>,
    key: ProcessKey,
    action: RowMenuAction,
) -> bool {
    if *armed == Some((key, action)) {
        *armed = None;
        true
    } else {
        *armed = Some((key, action));
        false
    }
}

pub(crate) fn menu_item_btn(
    ui: &mut egui::Ui,
    theme: &Theme,
    label: &str,
    color: egui::Color32,
    enabled: bool,
    tip: Option<&str>,
) -> bool {
    let fg = if enabled {
        color
    } else {
        theme.palette.text_secondary.gamma_multiply(0.45)
    };
    let btn = egui::Button::new(egui::RichText::new(label).size(12.5).color(fg))
        .fill(egui::Color32::TRANSPARENT)
        .stroke(egui::Stroke::NONE)
        .corner_radius(egui::CornerRadius::same(5))
        .min_size(egui::vec2(176.0, 24.0));
    let mut resp = ui.add_enabled(enabled, btn);
    if let Some(t) = tip {
        resp = resp.on_hover_text(t);
    }
    resp.clicked()
}

const ROW_MENU_EST_SIZE: egui::Vec2 = egui::vec2(196.0, 260.0);

/// Clamps a frozen row-actions menu anchor inside `viewport` with 8 px padding
/// so left-edge `⋯` clicks and right/bottom-edge right-clicks never clip.
pub(crate) fn clamp_menu_anchor(pos: egui::Pos2, menu_size: egui::Vec2, viewport: egui::Rect) -> egui::Pos2 {
    const PAD: f32 = 8.0;
    let min_x = viewport.min.x + PAD;
    let max_x = (viewport.max.x - menu_size.x - PAD).max(min_x);
    let min_y = viewport.min.y + PAD;
    let max_y = (viewport.max.y - menu_size.y - PAD).max(min_y);
    egui::pos2(pos.x.clamp(min_x, max_x), pos.y.clamp(min_y, max_y))
}

/// Reorders `rows` to match `frozen_order`, appending any newly appeared rows
/// at the end in their live sorted order.
fn apply_frozen_row_order(rows: &mut [DisplayRow<'_>], frozen_order: &[ProcessKey]) {
    let rank: HashMap<ProcessKey, usize> = frozen_order
        .iter()
        .enumerate()
        .map(|(idx, &key)| (key, idx))
        .collect();
    rows.sort_by_key(|row| rank.get(&row.key).copied().unwrap_or(usize::MAX));
}

/// Renders the shared quick-actions menu opened by either `⋯` or right-click.
/// Returns `true` when the menu should close (false during first confirm click).
fn render_row_actions_menu(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut ProcessTableState,
    item: &DisplayRow<'_>,
    background: &Background,
    event_out: &mut Option<TableEvent>,
) -> bool {
    let mut should_close = false;
    ui.set_min_width(180.0);
    ui.spacing_mut().item_spacing.y = 2.0;

    let can_control = row_can_control(item);
    let disabled_tip = if item.protected || item.is_system {
        Some("Protected Windows process — action disabled")
    } else if item.record.end_time_ms.is_some() {
        Some("Exited process — live action disabled")
    } else {
        None
    };
    let pid = item.record.pid;
    let is_paused = if item.has_sample {
        item.is_suspended
    } else {
        state.last_paused_pids.contains(&pid)
    };

    if menu_item_btn(ui, theme, "Inspect", theme.palette.text, true, None) {
        state.armed_action = None;
        *event_out = Some(TableEvent::Selected(item.key));
        should_close = true;
    }

    ui.separator();

    let pause_label = if is_paused { "Resume" } else { "Pause" };
    if menu_item_btn(
        ui,
        theme,
        pause_label,
        theme.palette.text,
        can_control,
        disabled_tip,
    ) {
        state.armed_action = None;
        if is_paused {
            state.last_paused_pids.remove(&pid);
            background.send(UiCommand::ResumeProcess { pid });
        } else {
            state.last_paused_pids.insert(pid);
            background.send(UiCommand::SuspendProcess { pid });
        }
        should_close = true;
    }

    let end_task_armed = state.armed_action == Some((item.key, RowMenuAction::EndTask));
    if menu_item_btn(
        ui,
        theme,
        if end_task_armed {
            "Confirm End Task?"
        } else {
            "End Task"
        },
        theme.palette.danger,
        can_control,
        disabled_tip.or(Some("Click twice to terminate this process")),
    ) {
        if confirm_arm_step(&mut state.armed_action, item.key, RowMenuAction::EndTask) {
            background.send(UiCommand::KillProcess { pid });
            should_close = true;
        }
    }

    let end_tree_armed = state.armed_action == Some((item.key, RowMenuAction::EndTree));
    if menu_item_btn(
        ui,
        theme,
        if end_tree_armed {
            "Confirm End Tree?"
        } else {
            "End Tree"
        },
        theme.palette.danger,
        can_control,
        disabled_tip.or(Some("Click twice to terminate this process and its children")),
    ) {
        if confirm_arm_step(&mut state.armed_action, item.key, RowMenuAction::EndTree) {
            background.send(UiCommand::KillTree { pid });
            should_close = true;
        }
    }

    let can_ifeo = !item.protected && !item.is_system;
    let ifeo_disabled_tip = if item.protected || item.is_system {
        Some("Protected Windows process — action disabled")
    } else {
        None
    };
    if item.is_disabled {
        if menu_item_btn(
            ui,
            theme,
            "Unblock launch",
            theme.palette.success,
            can_ifeo,
            ifeo_disabled_tip.or(Some("Re-enable launches and remove Garud's IFEO block")),
        ) {
            background.send(UiCommand::EnableApp {
                image_name: item.name.to_string(),
            });
            should_close = true;
        }
    } else {
        let block_app_armed = state.armed_action == Some((item.key, RowMenuAction::BlockApp));
        if menu_item_btn(
            ui,
            theme,
            if block_app_armed {
                "Confirm Block Launch?"
            } else {
                "Block launch"
            },
            theme.palette.danger,
            can_ifeo,
            ifeo_disabled_tip.or(Some(
                "Click twice to block this app from launching. Use Access dropdown for network blocking.",
            )),
        ) {
            if confirm_arm_step(&mut state.armed_action, item.key, RowMenuAction::BlockApp) {
                background.send(UiCommand::DisableApp {
                    image_name: item.name.to_string(),
                });
                should_close = true;
            }
        }
    }

    if let Some(publisher) = item
        .record
        .publisher
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "_")
    {
        let block_pub_armed = state.armed_action == Some((item.key, RowMenuAction::BlockPublisher));
        if menu_item_btn(
            ui,
            theme,
            if block_pub_armed {
                "Confirm Block Publisher?"
            } else {
                "Block Publisher"
            },
            theme.palette.danger,
            can_control,
            disabled_tip.or(Some(
                "Click twice to block apps signed by this publisher from launching",
            )),
        ) {
            if confirm_arm_step(
                &mut state.armed_action,
                item.key,
                RowMenuAction::BlockPublisher,
            ) {
                background.send(UiCommand::DisablePublisher {
                    publisher: publisher.to_string(),
                });
                should_close = true;
            }
        }
    }

    ui.separator();

    let path = item.record.image_path.trim();
    let has_path = !path.is_empty();
    let can_open_folder = has_path && path.contains('\\');
    if menu_item_btn(
        ui,
        theme,
        "Open folder",
        theme.palette.text,
        can_open_folder,
        (!can_open_folder).then_some("No local executable folder path"),
    ) {
        state.armed_action = None;
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{path}"))
            .spawn();
        should_close = true;
    }

    if menu_item_btn(ui, theme, "Copy path", theme.palette.text, has_path, None) {
        state.armed_action = None;
        ui.ctx().copy_text(path.to_string());
        should_close = true;
    }

    if menu_item_btn(ui, theme, "Copy PID", theme.palette.text, true, None) {
        state.armed_action = None;
        ui.ctx().copy_text(pid.to_string());
        should_close = true;
    }

    if menu_item_btn(
        ui,
        theme,
        "Mute alerts",
        theme.palette.text,
        !item.name.trim().is_empty(),
        Some("Exclude this app from alert notifications"),
    ) {
        state.armed_action = None;
        *event_out = Some(TableEvent::MuteAlerts(item.name.to_string()));
        should_close = true;
    }

    should_close
}

fn visible_reference_ceiling(rows: &[DisplayRow<'_>], metric: SparkMetric) -> f32 {
    match metric {
        SparkMetric::Cpu => rows
            .iter()
            .map(|r| r.cpu_percent)
            .fold(10.0_f32, f32::max),
        SparkMetric::Gpu => rows
            .iter()
            .map(|r| r.gpu_percent)
            .fold(10.0_f32, f32::max),
        SparkMetric::RamMb => rows
            .iter()
            .map(|r| r.ram_bytes as f32 / (1024.0 * 1024.0))
            .fold(256.0_f32, f32::max),
        SparkMetric::DiskMbPerSec => rows
            .iter()
            .filter_map(|r| r.disk_bytes_per_sec)
            .map(|b| b as f32 / 1_000_000.0)
            .fold(1.0_f32, f32::max),
        SparkMetric::NetMbps => rows
            .iter()
            .filter_map(|r| r.net_bytes_per_sec)
            .map(|b| b as f32 * 8.0 / 1_000_000.0)
            .fold(1.0_f32, f32::max),
    }
}

fn parent_folder_hint(image_path: &str) -> &str {
    let trimmed = image_path.trim();
    let Some(pos) = trimmed.rfind(['\\', '/']) else {
        return "";
    };
    let parent = &trimmed[..pos];
    parent.rsplit(['\\', '/']).next().unwrap_or(parent)
}

fn format_ram(ram_bytes: u64) -> String {
    let mb = ram_bytes as f64 / (1024.0 * 1024.0);
    if mb >= 1024.0 {
        format!("{:.1} GB", mb / 1024.0)
    } else {
        format!("{mb:.0} MB")
    }
}

/// True for Windows pseudo-processes and core service host names that should
/// use a quiet monochrome glyph when no extracted icon is available.
pub fn is_system_host_name(name: &str) -> bool {
    const SYSTEM_HOSTS: [&str; 23] = [
        "System",
        "System Idle Process",
        "Idle",
        "[System Process]",
        "System Process",
        "Registry",
        "Memory Compression",
        "Secure System",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "spoolsv.exe",
        "taskhostw.exe",
        "conhost.exe",
        "dllhost.exe",
        "runtimebroker.exe",
        "searchindexer.exe",
    ];
    SYSTEM_HOSTS
        .iter()
        .any(|host| name.eq_ignore_ascii_case(host))
}

fn paint_app_badge(
    ui: &mut egui::Ui,
    theme: &Theme,
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    image_path: &str,
    name: &str,
    idle: bool,
) {
    paint_app_badge_sized(ui, theme, icon_textures, image_path, name, idle, 22.0);
}

fn is_garud_binary(name: &str) -> bool {
    name.eq_ignore_ascii_case("garud-ui.exe")
        || name.eq_ignore_ascii_case("garud-daemon.exe")
        || name.eq_ignore_ascii_case("garud.exe")
}

/// Normalizes an executable path for consistent icon cache lookups across tabs
/// (strips quotes, `\\?\` prefix, trailing whitespace, normalizes `/` -> `\`, lowercases).
pub(crate) fn normalize_icon_key(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim();
    let no_ext = trimmed.strip_prefix(r"\\?\").unwrap_or(trimmed);
    no_ext.replace('/', "\\").to_ascii_lowercase()
}

/// Finds the best matching key inside `keys` using:
/// 1) exact normalized full path match, then
/// 2) case-insensitive basename match against already-loaded entries.
pub(crate) fn resolve_icon_key<'a, I>(
    keys: I,
    image_path: &str,
    name: &str,
) -> Option<&'a str>
where
    I: Iterator<Item = &'a str> + Clone,
{
    let norm = normalize_icon_key(image_path);
    if !norm.is_empty() {
        if let Some(exact) = keys.clone().find(|k| *k == norm || normalize_icon_key(k) == norm) {
            return Some(exact);
        }
    }
    let path_base = process_name(&norm).to_ascii_lowercase();
    let name_base = process_name(name).to_ascii_lowercase();
    for candidate in [path_base, name_base] {
        if candidate.is_empty() {
            continue;
        }
        if let Some(hit) = keys.clone().find(|k| {
            let kb = process_name(k).to_ascii_lowercase();
            !kb.is_empty() && kb == candidate
        }) {
            return Some(hit);
        }
    }
    None
}

/// Shared app-icon resolver used across Monitor, Apps, Events, Inspector, and popups.
pub(crate) fn resolve_icon_texture<'a>(
    icon_textures: &'a HashMap<String, Option<egui::TextureHandle>>,
    image_path: &str,
    name: &str,
) -> Option<&'a egui::TextureHandle> {
    let loaded = icon_textures
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|_| k.as_str()));
    let hit = resolve_icon_key(loaded, image_path, name)?;
    icon_textures.get(hit)?.as_ref()
}

pub(crate) fn paint_app_badge_sized(
    ui: &mut egui::Ui,
    theme: &Theme,
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    image_path: &str,
    name: &str,
    idle: bool,
    size: f32,
) {
    if is_garud_binary(name) || is_garud_binary(process_name(image_path)) {
        if let Some(tex) = crate::branding::brand_logo_texture(ui.ctx()) {
            let mut img = egui::Image::from_texture(&tex)
                .uv(crate::branding::logo_uv_crop())
                .fit_to_exact_size(egui::vec2(size, size));
            if idle {
                img = img.tint(theme.idle_icon_tint());
            }
            ui.add(img);
            return;
        }
    }

    if is_system_host_name(name) || is_system_host_name(image_path) {
        paint_system_host_glyph_sized(ui, theme, idle, size);
        return;
    }

    if let Some(tex) = resolve_icon_texture(icon_textures, image_path, name) {
        let corner = ((size * 0.22).round() as u8).max(3);
        let mut img = egui::Image::from_texture(tex)
            .fit_to_exact_size(egui::vec2(size, size))
            .corner_radius(egui::CornerRadius::same(corner));
        if idle {
            img = img.tint(theme.idle_icon_tint());
        }
        ui.add(img);
        return;
    }

    let initials = monogram_initials(name);
    let (mut bg, mut fg) = theme.monogram_colors(name);
    if idle {
        bg = bg.gamma_multiply(0.55);
        fg = fg.gamma_multiply(0.55);
    }
    let corner = ((size * 0.26).round() as u8).max(3);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    ui.painter()
        .rect_filled(rect, egui::CornerRadius::same(corner), bg);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        initials,
        egui::FontId::proportional((size * 0.48).max(8.5)),
        fg,
    );
}

fn paint_system_host_glyph_sized(ui: &mut egui::Ui, theme: &Theme, idle: bool, size: f32) {
    let (bg, fg) = theme.system_glyph_colors();
    let (bg, fg) = if idle {
        (bg.gamma_multiply(0.55), fg.gamma_multiply(0.55))
    } else {
        (bg, fg)
    };
    let corner = ((size * 0.26).round() as u8).max(3);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, egui::CornerRadius::same(corner), bg);
    painter.rect_stroke(
        rect.shrink(0.5),
        egui::CornerRadius::same(corner),
        egui::Stroke::new(
            1.0,
            theme.palette.tokens.border.gamma_multiply(if idle { 0.4 } else { 0.7 }),
        ),
        egui::StrokeKind::Inside,
    );
    let scale = (size / 22.0).max(0.6);
    let center = rect.center();
    painter.circle_stroke(center, 2.9 * scale, egui::Stroke::new(1.15 * scale, fg));
    painter.circle_filled(center, 1.0 * scale, fg);
    for step in 0..8 {
        let angle = (step as f32) * std::f32::consts::FRAC_PI_4;
        let dir = egui::vec2(angle.cos(), angle.sin());
        painter.line_segment(
            [center + dir * (4.0 * scale), center + dir * (5.5 * scale)],
            egui::Stroke::new(1.15 * scale, fg),
        );
    }
}

fn paint_mini_sparkline(
    ui: &mut egui::Ui,
    theme: &Theme,
    pts: &[f32],
    ceiling: f32,
    metric: SparkMetric,
    idle: bool,
) {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(84.0, 20.0), egui::Sense::hover());
    let inner = rect.shrink2(egui::vec2(2.0, 2.0));
    let floor_y = inner.max.y;

    // Faint 0 baseline anchored at the bottom of the sparkline
    ui.painter().line_segment(
        [egui::pos2(inner.min.x, floor_y), egui::pos2(inner.max.x, floor_y)],
        egui::Stroke::new(1.0, theme.grid_line()),
    );

    if pts.len() >= 2 {
        let color = match metric {
            SparkMetric::Cpu => theme.chart.cpu,
        SparkMetric::Gpu => theme.chart.gpu0,
            SparkMetric::RamMb => theme.chart.memory,
            SparkMetric::DiskMbPerSec => theme.chart.disk_read,
            SparkMetric::NetMbps => theme.chart.net_down,
        };
        let stroke_color = if idle {
            color.gamma_multiply(0.45)
        } else {
            color.gamma_multiply(0.9)
        };
        let step = inner.width() / (pts.len() - 1) as f32;
        let coords: Vec<egui::Pos2> = pts
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let frac = (v / ceiling.max(0.001)).clamp(0.0, 1.0);
                egui::pos2(
                    inner.min.x + i as f32 * step,
                    floor_y - frac * inner.height(),
                )
            })
            .collect();

        if !idle {
            charts::paint_mesh_gradient(ui.painter(), &coords, floor_y, color);
        }
        ui.painter()
            .add(egui::Shape::line(coords, egui::Stroke::new(1.3, stroke_color)));
    }

    if let Some(&now) = pts.last() {
        let avg = pts.iter().sum::<f32>() / pts.len().max(1) as f32;
        let peak = pts.iter().copied().fold(0.0_f32, f32::max);
        let unit = match metric {
            SparkMetric::Cpu => "%",
        SparkMetric::Gpu => "%",
            SparkMetric::RamMb => " MB",
            SparkMetric::DiskMbPerSec => " MB/s",
            SparkMetric::NetMbps => " Mbps",
        };
        resp.on_hover_text(format!(
            "Now: {now:.1}{unit}\nAvg: {avg:.1}{unit}\nPeak: {peak:.1}{unit}"
        ));
    }
}

fn paint_metric_chip(
    ui: &mut egui::Ui,
    theme: &Theme,
    tab: MetricTab,
    item: &DisplayRow<'_>,
    ram_total_bytes: u64,
    idle: bool,
) {
    let (text, color): (String, egui::Color32) = if tab == MetricTab::Processes {
        (format!("×{}", item.group_count), theme.chart.processes)
    } else if !item.has_sample {
        ("—".to_string(), theme.palette.text_secondary)
    } else {
        match tab {
            MetricTab::Memory => {
                let pct = if ram_total_bytes > 0 {
                    (item.ram_bytes as f64 / ram_total_bytes as f64) * 100.0
                } else {
                    0.0
                };
                let col = theme.usage_color(pct, 70.0, 88.0, theme.chart.memory, true);
                (format_ram(item.ram_bytes), col)
            }
            MetricTab::Gpu | MetricTab::GpuAdapter(_) => {
                let pct = f64::from(item.gpu_percent.clamp(0.0, 100.0));
                let base = if tab == MetricTab::GpuAdapter(1) {
                    theme.chart.gpu1
                } else {
                    theme.chart.gpu0
                };
                let col = if pct > 0.05 {
                    theme.usage_color(pct, 60.0, 85.0, base, true)
                } else {
                    theme.palette.text_secondary
                };
                (format!("{:.1}%", item.gpu_percent), col)
            }
            MetricTab::Disk => {
                let mb_s = item.disk_bytes_per_sec.unwrap_or(0) as f64 / 1_000_000.0;
                let (label, col) = match (item.disk_read_bps, item.disk_write_bps) {
                    (Some(r), Some(w)) if r > 50_000 && w > 50_000 => (
                        format!("R{:.1} W{:.1}", r as f64 / 1_000_000.0, w as f64 / 1_000_000.0),
                        if r >= w { theme.chart.disk_read } else { theme.chart.disk_write },
                    ),
                    (Some(r), Some(_)) if r > 50_000 => (
                        format!("R {:.1} MB/s", r as f64 / 1_000_000.0),
                        theme.chart.disk_read,
                    ),
                    (Some(_), Some(w)) if w > 50_000 => (
                        format!("W {:.1} MB/s", w as f64 / 1_000_000.0),
                        theme.chart.disk_write,
                    ),
                    _ => {
                        let c = if mb_s > 0.05 {
                            theme.chart.disk_read
                        } else {
                            theme.palette.text_secondary
                        };
                        (format!("{mb_s:.1} MB/s"), c)
                    }
                };
                (label, col)
            }
            MetricTab::Net => {
                let (text, col) = match (item.net_down_bps, item.net_up_bps) {
                    (Some(d), Some(u)) if d > 12_500 && u > 12_500 => (
                        format!(
                            "↓{:.1} ↑{:.1}",
                            d as f64 * 8.0 / 1_000_000.0,
                            u as f64 * 8.0 / 1_000_000.0
                        ),
                        if d >= u { theme.chart.net_down } else { theme.chart.net_up },
                    ),
                    (Some(d), Some(_)) if d > 12_500 => (
                        format!("↓ {:.1} Mbps", d as f64 * 8.0 / 1_000_000.0),
                        theme.chart.net_down,
                    ),
                    (Some(_), Some(u)) if u > 12_500 => (
                        format!("↑ {:.1} Mbps", u as f64 * 8.0 / 1_000_000.0),
                        theme.chart.net_up,
                    ),
                    _ => {
                        let t = item
                            .net_bytes_per_sec
                            .map(|bps| format!("{:.1} Mbps", bps as f64 * 8.0 / 1_000_000.0))
                            .unwrap_or_else(|| "—".to_string());
                        let c = item
                            .net_bytes_per_sec
                            .filter(|&bps| bps > 12_500)
                            .map(|_| theme.chart.net_down)
                            .unwrap_or(theme.palette.text_secondary);
                        (t, c)
                    }
                };
                (text, col)
            }
            MetricTab::Power => match item.est_power_mw {
                Some(mw) if mw >= 1000.0 => (
                    format!("{:.1} W", mw / 1000.0),
                    theme.usage_color(f64::from(mw / 1000.0), 5.0, 20.0, theme.subsystem.temp, true),
                ),
                Some(mw) if mw > 0.5 => (format!("{mw:.0} mW"), theme.chart.net_down),
                Some(_) => ("0 mW".to_string(), theme.palette.text_secondary),
                None => ("—".to_string(), theme.palette.text_secondary),
            },
            _ => {
                let pct = f64::from(item.cpu_percent.clamp(0.0, 100.0));
                let col = if pct > 0.05 {
                    theme.usage_color(pct, 60.0, 85.0, theme.chart.cpu, true)
                } else {
                    theme.palette.text_secondary
                };
                (format!("{:.1}%", item.cpu_percent), col)
            }
        }
    };
    let color = if idle {
        theme.palette.text_secondary
    } else {
        color
    };
    let bg = color.gamma_multiply(if idle {
        0.06
    } else if theme.palette.is_dark {
        0.14
    } else {
        0.10
    });
    let fg = if idle {
        theme.palette.text_secondary.gamma_multiply(0.65)
    } else if theme.palette.is_dark {
        color
    } else {
        theme.palette.text
    };
    egui::Frame::NONE
        .fill(bg)
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).monospace().size(12.5).color(fg));
        });
}

fn flat_sort_header(
    header: &mut egui_extras::TableRow<'_, '_>,
    theme: &Theme,
    state: &mut ProcessTableState,
    col: SortColumn,
    label: &str,
) {
    header.col(|ui| {
        let arrow = if state.sort_col == col {
            if state.sort_asc { " ↑" } else { " ↓" }
        } else {
            ""
        };
        let color = if state.sort_col == col {
            theme.palette.accent
        } else {
            theme.palette.text_secondary
        };
        let btn = egui::Button::new(
            egui::RichText::new(format!("{label}{arrow}"))
                .size(12.5)
                .color(color),
        )
        .frame(false);
        if ui.add(btn).clicked() {
            if state.sort_col == col {
                state.sort_asc = !state.sort_asc;
            } else {
                state.sort_col = col;
                state.sort_asc = matches!(col, SortColumn::Name | SortColumn::Pid);
            }
        }
    });
}

fn make_leaf_row<'a>(
    record: &'a ProcessRecord,
    sample_by_pid: &HashMap<u32, &'a ProcessSample>,
    rules: &'a RuleSet,
    auto_rules: &[AutoRule],
    depth: usize,
    has_children: bool,
    is_collapsed: bool,
    allow_exited_sample: bool,
) -> DisplayRow<'a> {
    let name = process_name(&record.image_path);
    let sample = (record.end_time_ms.is_none() || allow_exited_sample)
        .then(|| sample_by_pid.get(&record.pid).copied())
        .flatten();
    let fw_rule = matching_rule(rules, &record.image_path);
    let fw_mode = fw_rule.map(|r| r.mode).unwrap_or(FirewallMode::AllowAll);
    let ecoqos = auto_rules.iter().any(|rule| {
        rule.ecoqos && rule_matches(rule, name, &record.image_path, record.publisher.as_deref())
    });

    DisplayRow {
        record,
        key: (record.pid, record.start_time_ms),
        name,
        depth,
        has_children,
        is_collapsed,
        group_key: None,
        group_count: 1,
        cpu_percent: sample.map(|s| s.cpu_percent).unwrap_or(0.0),
        gpu_percent: sample.map(|s| s.gpu_percent).unwrap_or(0.0),
        est_power_mw: sample.and_then(|s| s.est_power_mw),
        ram_bytes: sample.map(|s| s.ram_bytes).unwrap_or(0),
        disk_bytes_per_sec: sample
            .map(|s| s.disk_read_bytes_per_sec.saturating_add(s.disk_write_bytes_per_sec)),
        disk_read_bps: sample.and_then(|s| (!allow_exited_sample).then_some(s.disk_read_bytes_per_sec)),
        disk_write_bps: sample.and_then(|s| (!allow_exited_sample).then_some(s.disk_write_bytes_per_sec)),
        net_bytes_per_sec: sample.and_then(|s| match (s.net_down_bytes_per_sec, s.net_up_bytes_per_sec) {
            (Some(d), Some(u)) => Some(d.saturating_add(u)),
            _ => None,
        }),
        net_down_bps: sample.and_then(|s| (!allow_exited_sample).then_some(s.net_down_bytes_per_sec).flatten()),
        net_up_bps: sample.and_then(|s| (!allow_exited_sample).then_some(s.net_up_bytes_per_sec).flatten()),
        has_sample: sample.is_some(),
        is_suspended: sample.is_some_and(|s| s.is_suspended),
        fw_mode,
        fw_rule,
        ecoqos,
        is_disabled: false,
        is_system: is_system_pid_or_protected(record),
        protected: is_protected_process(&record.image_path),
    }
}

fn primary_metric_cmp(a: &DisplayRow<'_>, b: &DisplayRow<'_>, tab: MetricTab) -> Ordering {
    match tab {
        MetricTab::Memory => a.ram_bytes.cmp(&b.ram_bytes),
        MetricTab::Gpu | MetricTab::GpuAdapter(_) => a.gpu_percent.total_cmp(&b.gpu_percent),
        MetricTab::Disk => a
            .disk_bytes_per_sec
            .unwrap_or(0)
            .cmp(&b.disk_bytes_per_sec.unwrap_or(0)),
        MetricTab::Net => a
            .net_bytes_per_sec
            .unwrap_or(0)
            .cmp(&b.net_bytes_per_sec.unwrap_or(0)),
        MetricTab::Power => a
            .est_power_mw
            .unwrap_or(0.0)
            .total_cmp(&b.est_power_mw.unwrap_or(0.0)),
        MetricTab::Processes => a.group_count.cmp(&b.group_count),
        _ => a.cpu_percent.total_cmp(&b.cpu_percent),
    }
}

fn compare_rows(
    a: &DisplayRow<'_>,
    b: &DisplayRow<'_>,
    col: SortColumn,
    asc: bool,
    tab: MetricTab,
) -> Ordering {
    // Always keep rows with an active sample at this timestamp strictly above
    // `—` / unattributed rows on metric sorts so exited processes never crowd the top.
    if matches!(
        col,
        SortColumn::Ram | SortColumn::Disk | SortColumn::Net | SortColumn::Usage
    ) && !matches!(tab, MetricTab::Processes)
        && a.has_sample != b.has_sample
    {
        return if a.has_sample {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let ord = match col {
        SortColumn::Pid => a.record.pid.cmp(&b.record.pid),
        SortColumn::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
        SortColumn::Ram => a.ram_bytes.cmp(&b.ram_bytes),
        SortColumn::Disk => a
            .disk_bytes_per_sec
            .unwrap_or(0)
            .cmp(&b.disk_bytes_per_sec.unwrap_or(0)),
        SortColumn::Net => a
            .net_bytes_per_sec
            .unwrap_or(0)
            .cmp(&b.net_bytes_per_sec.unwrap_or(0)),
        SortColumn::Usage => primary_metric_cmp(a, b, tab),
    };
    let ord = if asc { ord } else { ord.reverse() };
    ord.then_with(|| a.record.pid.cmp(&b.record.pid))
}

fn build_grouped_rows<'a>(
    processes: &'a [ProcessRecord],
    sample_by_pid: &HashMap<u32, &'a ProcessSample>,
    rules: &'a RuleSet,
    auto_rules: &[AutoRule],
    search_lc: &str,
    tab: MetricTab,
    state: &ProcessTableState,
    show_historical_both: bool,
) -> Vec<DisplayRow<'a>> {
    let mut groups: HashMap<String, Vec<&'a ProcessRecord>> = HashMap::new();
    for proc_rec in processes {
        if !matches_run_state(proc_rec, state.run_filter, show_historical_both) {
            continue;
        }
        if state.disabled_only && !is_record_disabled(proc_rec, state) {
            continue;
        }
        let name = process_name(&proc_rec.image_path);
        if !search_lc.is_empty()
            && !name.to_lowercase().contains(search_lc)
            && !proc_rec.image_path.to_lowercase().contains(search_lc)
            && !proc_rec
                .publisher
                .as_deref()
                .unwrap_or("")
                .to_lowercase()
                .contains(search_lc)
            && !proc_rec.pid.to_string().contains(search_lc)
        {
            continue;
        }
        // Unified executable basename key so instances never split across
        // mismatched or unreadable Authenticode publisher strings.
        let gkey = name.to_ascii_lowercase();
        groups.entry(gkey).or_default().push(proc_rec);
    }

    let mut top_rows: Vec<(String, DisplayRow<'a>, Vec<DisplayRow<'a>>)> = Vec::new();
    for (gkey, members) in groups {
        let mut leaf_rows: Vec<DisplayRow<'a>> = members
            .iter()
            .map(|r| {
                let mut row = make_leaf_row(
                    r,
                    sample_by_pid,
                    rules,
                    auto_rules,
                    1,
                    false,
                    false,
                    show_historical_both,
                );
                row.is_disabled = is_record_disabled(r, state);
                row
            })
            .collect();
        leaf_rows.sort_by(|a, b| compare_rows(a, b, state.sort_col, state.sort_asc, tab));

        let rep = leaf_rows[0].record;
        let is_multi = leaf_rows.len() > 1;
        let expanded = state.expanded_groups.contains(&gkey);
        let total_cpu: f32 = leaf_rows.iter().map(|r| r.cpu_percent).sum();
        let total_gpu: f32 = leaf_rows
            .iter()
            .map(|r| r.gpu_percent)
            .sum::<f32>()
            .clamp(0.0, 100.0);
        let total_ram: u64 = leaf_rows.iter().map(|r| r.ram_bytes).sum();
        let any_sample = leaf_rows.iter().any(|r| r.has_sample);
        let total_disk = any_sample.then(|| {
            leaf_rows
                .iter()
                .filter_map(|r| r.disk_bytes_per_sec)
                .sum()
        });
        let any_net = leaf_rows.iter().any(|r| r.net_bytes_per_sec.is_some());
        let total_net = any_net.then(|| {
            leaf_rows
                .iter()
                .filter_map(|r| r.net_bytes_per_sec)
                .sum()
        });
        let any_ecoqos = leaf_rows.iter().any(|r| r.ecoqos);
        let any_disabled = leaf_rows.iter().any(|r| r.is_disabled);

        let mut summary = make_leaf_row(
            rep,
            sample_by_pid,
            rules,
            auto_rules,
            0,
            is_multi,
            is_multi && !expanded,
            show_historical_both,
        );
        summary.group_key = is_multi.then_some(gkey.clone());
        summary.group_count = leaf_rows.len();
        summary.cpu_percent = total_cpu;
        summary.gpu_percent = total_gpu;
        summary.ram_bytes = total_ram;
        summary.disk_bytes_per_sec = total_disk;
        summary.disk_read_bps = leaf_rows
            .iter()
            .any(|r| r.disk_read_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.disk_read_bps).sum());
        summary.disk_write_bps = leaf_rows
            .iter()
            .any(|r| r.disk_write_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.disk_write_bps).sum());
        summary.net_bytes_per_sec = total_net;
        summary.net_down_bps = leaf_rows
            .iter()
            .any(|r| r.net_down_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.net_down_bps).sum());
        summary.net_up_bps = leaf_rows
            .iter()
            .any(|r| r.net_up_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.net_up_bps).sum());
        summary.has_sample = any_sample;
        summary.ecoqos = any_ecoqos;
        summary.is_disabled = any_disabled;

        let children = if is_multi && expanded {
            leaf_rows
        } else {
            Vec::new()
        };
        top_rows.push((gkey, summary, children));
    }

    top_rows.sort_by(|a, b| compare_rows(&a.1, &b.1, state.sort_col, state.sort_asc, tab));

    let mut flat = Vec::new();
    for (_gkey, summary, children) in top_rows {
        flat.push(summary);
        flat.extend(children);
    }
    flat
}

#[allow(clippy::too_many_arguments)]
fn build_publisher_rows<'a>(
    processes: &'a [ProcessRecord],
    sample_by_pid: &HashMap<u32, &'a ProcessSample>,
    rules: &'a RuleSet,
    auto_rules: &[AutoRule],
    search_lc: &str,
    tab: MetricTab,
    state: &ProcessTableState,
    show_historical_both: bool,
) -> Vec<DisplayRow<'a>> {
    let mut groups: HashMap<String, (&'a str, Vec<&'a ProcessRecord>)> = HashMap::new();
    for proc_rec in processes {
        if !matches_run_state(proc_rec, state.run_filter, show_historical_both) {
            continue;
        }
        if state.disabled_only && !is_record_disabled(proc_rec, state) {
            continue;
        }
        let name = process_name(&proc_rec.image_path);
        let pub_label = clean_publisher_label(proc_rec.publisher.as_deref())
            .unwrap_or("Unsigned / Unknown");
        if !search_lc.is_empty()
            && !name.to_lowercase().contains(search_lc)
            && !proc_rec.image_path.to_lowercase().contains(search_lc)
            && !pub_label.to_lowercase().contains(search_lc)
            && !proc_rec.pid.to_string().contains(search_lc)
        {
            continue;
        }
        let gkey = format!("pub:{}", pub_label.to_ascii_lowercase());
        groups
            .entry(gkey)
            .or_insert_with(|| (pub_label, Vec::new()))
            .1
            .push(proc_rec);
    }

    let mut top_rows: Vec<(String, DisplayRow<'a>, Vec<DisplayRow<'a>>)> = Vec::new();
    for (gkey, (pub_label, members)) in groups {
        let mut leaf_rows: Vec<DisplayRow<'a>> = members
            .iter()
            .map(|r| {
                let mut row = make_leaf_row(
                    r,
                    sample_by_pid,
                    rules,
                    auto_rules,
                    1,
                    false,
                    false,
                    show_historical_both,
                );
                row.is_disabled = is_record_disabled(r, state);
                row
            })
            .collect();
        leaf_rows.sort_by(|a, b| compare_rows(a, b, state.sort_col, state.sort_asc, tab));

        let rep = leaf_rows[0].record;
        let expanded = state.expanded_groups.contains(&gkey);
        let total_cpu: f32 = leaf_rows.iter().map(|r| r.cpu_percent).sum();
        let total_gpu: f32 = leaf_rows
            .iter()
            .map(|r| r.gpu_percent)
            .sum::<f32>()
            .clamp(0.0, 100.0);
        let total_ram: u64 = leaf_rows.iter().map(|r| r.ram_bytes).sum();
        let any_sample = leaf_rows.iter().any(|r| r.has_sample);
        let total_disk = any_sample.then(|| {
            leaf_rows
                .iter()
                .filter_map(|r| r.disk_bytes_per_sec)
                .sum()
        });
        let any_net = leaf_rows.iter().any(|r| r.net_bytes_per_sec.is_some());
        let total_net = any_net.then(|| {
            leaf_rows
                .iter()
                .filter_map(|r| r.net_bytes_per_sec)
                .sum()
        });
        let any_ecoqos = leaf_rows.iter().any(|r| r.ecoqos);
        let any_disabled = leaf_rows.iter().any(|r| r.is_disabled)
            || state
                .disabled_publishers
                .contains(&pub_label.to_ascii_lowercase());

        let mut summary = make_leaf_row(
            rep,
            sample_by_pid,
            rules,
            auto_rules,
            0,
            true,
            !expanded,
            show_historical_both,
        );
        summary.name = pub_label;
        summary.group_key = Some(gkey.clone());
        summary.group_count = leaf_rows.len();
        summary.cpu_percent = total_cpu;
        summary.gpu_percent = total_gpu;
        summary.ram_bytes = total_ram;
        summary.disk_bytes_per_sec = total_disk;
        summary.disk_read_bps = leaf_rows
            .iter()
            .any(|r| r.disk_read_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.disk_read_bps).sum());
        summary.disk_write_bps = leaf_rows
            .iter()
            .any(|r| r.disk_write_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.disk_write_bps).sum());
        summary.net_bytes_per_sec = total_net;
        summary.net_down_bps = leaf_rows
            .iter()
            .any(|r| r.net_down_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.net_down_bps).sum());
        summary.net_up_bps = leaf_rows
            .iter()
            .any(|r| r.net_up_bps.is_some())
            .then(|| leaf_rows.iter().filter_map(|r| r.net_up_bps).sum());
        summary.has_sample = any_sample;
        summary.ecoqos = any_ecoqos;
        summary.is_disabled = any_disabled;

        let children = if expanded { leaf_rows } else { Vec::new() };
        top_rows.push((gkey, summary, children));
    }

    top_rows.sort_by(|a, b| compare_rows(&a.1, &b.1, state.sort_col, state.sort_asc, tab));

    let mut flat = Vec::new();
    for (_gkey, summary, children) in top_rows {
        flat.push(summary);
        flat.extend(children);
    }
    flat
}

#[allow(clippy::too_many_arguments)]
fn build_tree_rows<'a>(
    processes: &'a [ProcessRecord],
    sample_by_pid: &HashMap<u32, &'a ProcessSample>,
    rules: &'a RuleSet,
    auto_rules: &[AutoRule],
    search_lc: &str,
    tab: MetricTab,
    state: &ProcessTableState,
    show_historical_both: bool,
) -> Vec<DisplayRow<'a>> {
    let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
    for (idx, proc_rec) in processes.iter().enumerate() {
        by_pid.entry(proc_rec.pid).or_default().push(idx);
    }

    let mut parent_of: Vec<Option<usize>> = vec![None; processes.len()];
    let mut children_of: Vec<Vec<usize>> = vec![Vec::new(); processes.len()];

    for (idx, proc_rec) in processes.iter().enumerate() {
        if proc_rec.parent_pid == 0 || proc_rec.parent_pid == proc_rec.pid {
            continue;
        }
        if let Some(candidates) = by_pid.get(&proc_rec.parent_pid) {
            let parent_idx = candidates
                .iter()
                .copied()
                .filter(|&p| p != idx && processes[p].start_time_ms <= proc_rec.start_time_ms)
                .max_by_key(|&p| processes[p].start_time_ms);
            if let Some(p) = parent_idx {
                parent_of[idx] = Some(p);
                children_of[p].push(idx);
            }
        }
    }

    let mut visible = vec![false; processes.len()];
    for (idx, proc_rec) in processes.iter().enumerate() {
        if !matches_run_state(proc_rec, state.run_filter, show_historical_both) {
            continue;
        }
        if state.disabled_only && !is_record_disabled(proc_rec, state) {
            continue;
        }
        if search_lc.is_empty() {
            visible[idx] = true;
            continue;
        }
        let name = process_name(&proc_rec.image_path);
        let matches = name.to_lowercase().contains(search_lc)
            || proc_rec.image_path.to_lowercase().contains(search_lc)
            || proc_rec.pid.to_string().contains(search_lc);
        if matches {
            let mut cur = Some(idx);
            let mut hops = 0;
            while let Some(node) = cur {
                if visible[node] || hops > processes.len() {
                    break;
                }
                visible[node] = true;
                cur = parent_of[node];
                hops += 1;
            }
        }
    }

    let leaves: Vec<DisplayRow<'a>> = processes
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let has_children = children_of[idx].iter().any(|&c| visible[c]);
            let key = (r.pid, r.start_time_ms);
            let collapsed = has_children && state.collapsed_tree.contains(&key);
            make_leaf_row(
                r,
                sample_by_pid,
                rules,
                auto_rules,
                0,
                has_children,
                collapsed,
                show_historical_both,
            )
        })
        .collect();

    let mut roots: Vec<usize> = (0..processes.len())
        .filter(|&idx| parent_of[idx].is_none() && visible[idx])
        .collect();
    roots.sort_by(|&a, &b| compare_rows(&leaves[a], &leaves[b], state.sort_col, state.sort_asc, tab));

    let mut out = Vec::with_capacity(processes.len());
    let mut visited = vec![false; processes.len()];

    #[allow(clippy::too_many_arguments)]
    fn visit<'a>(
        idx: usize,
        depth: usize,
        processes: &'a [ProcessRecord],
        children_of: &[Vec<usize>],
        visible: &[bool],
        sample_by_pid: &HashMap<u32, &'a ProcessSample>,
        rules: &'a RuleSet,
        auto_rules: &[AutoRule],
        tab: MetricTab,
        state: &ProcessTableState,
        leaves: &[DisplayRow<'a>],
        visited: &mut [bool],
        out: &mut Vec<DisplayRow<'a>>,
    ) {
        if visited[idx] || !visible[idx] {
            return;
        }
        visited[idx] = true;
        let rec = &processes[idx];
        let mut kids: Vec<usize> = children_of[idx]
            .iter()
            .copied()
            .filter(|&c| visible[c])
            .collect();
        kids.sort_by(|&a, &b| compare_rows(&leaves[a], &leaves[b], state.sort_col, state.sort_asc, tab));

        let key = (rec.pid, rec.start_time_ms);
        let has_children = !kids.is_empty();
        let is_collapsed = has_children && state.collapsed_tree.contains(&key);
        let mut row = make_leaf_row(
            rec,
            sample_by_pid,
            rules,
            auto_rules,
            depth,
            has_children,
            is_collapsed,
            false,
        );
        row.is_disabled = is_record_disabled(rec, state);
        out.push(row);

        if !is_collapsed {
            for child in kids {
                visit(
                    child,
                    depth + 1,
                    processes,
                    children_of,
                    visible,
                    sample_by_pid,
                    rules,
                    auto_rules,
                    tab,
                    state,
                    leaves,
                    visited,
                    out,
                );
            }
        }
    }

    for root in roots {
        visit(
            root,
            0,
            processes,
            &children_of,
            &visible,
            sample_by_pid,
            rules,
            auto_rules,
            tab,
            state,
            &leaves,
            &mut visited,
            &mut out,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ipc::IntegrityLevel;

    fn proc_rec(pid: u32, ppid: u32, start: i64, path: &str) -> ProcessRecord {
        ProcessRecord {
            pid,
            parent_pid: ppid,
            image_path: path.to_string(),
            command_line: path.to_string(),
            working_directory: String::new(),
            start_time_ms: start,
            end_time_ms: None,
            exit_code: None,
            user: "user".to_string(),
            session_id: 1,
            integrity: IntegrityLevel::Medium,
            signature: SignatureStatus::Verified,
            publisher: Some("Acme".to_string()),
        }
    }

    #[test]
    fn grouped_and_tree_rows_handle_hierarchy_and_aggregation() {
        let procs = vec![
            proc_rec(100, 0, 1000, r"C:\Apps\parent.exe"),
            proc_rec(200, 100, 2000, r"C:\Apps\worker.exe"),
            proc_rec(201, 100, 3000, r"C:\Apps\worker.exe"),
        ];
        let samples = vec![
            ProcessSample {
                pid: 100,
                parent_pid: 0,
                name: "parent.exe".to_string(),
                cpu_percent: 5.0,
                ram_bytes: 10_000,
                disk_read_bytes_per_sec: 0,
                disk_write_bytes_per_sec: 0,
                net_down_bytes_per_sec: None,
                net_up_bytes_per_sec: None,
                private_bytes: None,
                is_suspended: false,
                gpu_percent: 2.0,
                est_power_mw: None,
            },
            ProcessSample {
                pid: 200,
                parent_pid: 100,
                name: "worker.exe".to_string(),
                cpu_percent: 12.0,
                ram_bytes: 20_000,
                disk_read_bytes_per_sec: 100,
                disk_write_bytes_per_sec: 50,
                net_down_bytes_per_sec: Some(1000),
                net_up_bytes_per_sec: Some(500),
                private_bytes: None,
                is_suspended: false,
                gpu_percent: 15.0,
                est_power_mw: None,
            },
            ProcessSample {
                pid: 201,
                parent_pid: 100,
                name: "worker.exe".to_string(),
                cpu_percent: 8.0,
                ram_bytes: 30_000,
                disk_read_bytes_per_sec: 0,
                disk_write_bytes_per_sec: 0,
                net_down_bytes_per_sec: None,
                net_up_bytes_per_sec: None,
                private_bytes: None,
                is_suspended: false,
                gpu_percent: 25.0,
                est_power_mw: None,
            },
        ];
        let by_pid: HashMap<u32, &ProcessSample> = samples.iter().map(|s| (s.pid, s)).collect();
        let rules = RuleSet::new_empty();
        let state = ProcessTableState::default();

        let grouped =
            build_grouped_rows(&procs, &by_pid, &rules, &[], "", MetricTab::Cpu, &state, false);
        assert_eq!(grouped.len(), 2);
        assert_eq!(grouped[0].name, "worker.exe");
        assert_eq!(grouped[0].group_count, 2);
        assert!((grouped[0].cpu_percent - 20.0).abs() < 1e-4);

        let by_count = build_grouped_rows(
            &procs,
            &by_pid,
            &rules,
            &[],
            "",
            MetricTab::Processes,
            &state,
            false,
        );
        assert_eq!(by_count[0].name, "worker.exe");
        assert_eq!(by_count[0].group_count, 2);
        assert_eq!(by_count[1].group_count, 1);

        let mut split_pub = procs.clone();
        split_pub[1].publisher = Some("Pub A".to_string());
        split_pub[2].publisher = None;
        let unified = build_grouped_rows(
            &split_pub,
            &by_pid,
            &rules,
            &[],
            "",
            MetricTab::Processes,
            &state,
            false,
        );
        assert_eq!(unified.len(), 2);
        assert_eq!(unified[0].group_count, 2);

        let by_gpu =
            build_grouped_rows(&procs, &by_pid, &rules, &[], "", MetricTab::Gpu, &state, false);
        assert_eq!(by_gpu[0].name, "worker.exe");
        assert!((by_gpu[0].gpu_percent - 40.0).abs() < 1e-4);
        assert!((by_gpu[1].gpu_percent - 2.0).abs() < 1e-4);

        let tree = build_tree_rows(
            &procs,
            &by_pid,
            &rules,
            &[],
            "worker",
            MetricTab::Cpu,
            &state,
            false,
        );
        assert_eq!(tree.len(), 3);
        assert_eq!(tree[0].name, "parent.exe");
        assert_eq!(tree[0].depth, 0);
        assert_eq!(tree[1].depth, 1);
        assert_eq!(tree[2].depth, 1);
    }

    #[test]
    fn publisher_grouping_disabled_filter_and_run_state_work() {
        let p1 = ProcessRecord {
            pid: 10,
            parent_pid: 1,
            image_path: r"C:\Apps\alpha.exe".to_string(),
            command_line: String::new(),
            working_directory: String::new(),
            start_time_ms: 1,
            end_time_ms: None,
            exit_code: None,
            user: String::new(),
            session_id: 1,
            integrity: IntegrityLevel::Medium,
            signature: SignatureStatus::Verified,
            publisher: Some("Acme Corp".to_string()),
        };
        let mut p2 = p1.clone();
        p2.pid = 11;
        p2.image_path = r"C:\Apps\beta.exe".to_string();
        let mut p3 = p1.clone();
        p3.pid = 12;
        p3.image_path = r"C:\Apps\exited.exe".to_string();
        p3.publisher = None;
        p3.end_time_ms = Some(500);
        let procs = vec![p1, p2, p3];

        let by_pid: HashMap<u32, &ProcessSample> = HashMap::new();
        let rules = RuleSet::new_empty();
        let mut state = ProcessTableState::default();

        // Publisher grouping collapsed shows 1 row for Acme Corp (×2).
        let pub_collapsed =
            build_publisher_rows(&procs, &by_pid, &rules, &[], "", MetricTab::Cpu, &state, false);
        assert_eq!(pub_collapsed.len(), 1);
        assert_eq!(pub_collapsed[0].name, "Acme Corp");
        assert_eq!(pub_collapsed[0].group_count, 2);

        // Expanding Acme Corp reveals its 2 children.
        state.expanded_groups.insert("pub:acme corp".to_string());
        let pub_expanded =
            build_publisher_rows(&procs, &by_pid, &rules, &[], "", MetricTab::Cpu, &state, false);
        assert_eq!(pub_expanded.len(), 3);

        // Exited toggle shows only ended processes.
        state.run_filter = RunStateFilter::Exited;
        let exited =
            build_publisher_rows(&procs, &by_pid, &rules, &[], "", MetricTab::Cpu, &state, false);
        assert_eq!(exited.len(), 1);
        assert_eq!(exited[0].name, "Unsigned / Unknown");
        assert_eq!(exited[0].group_count, 1);

        // Disabled filter narrows strictly to IFEO-blocked basenames/publishers.
        state.run_filter = RunStateFilter::Running;
        state.disabled_only = true;
        state.disabled_apps.insert("beta.exe".to_string());
        let disabled =
            build_grouped_rows(&procs, &by_pid, &rules, &[], "", MetricTab::Cpu, &state, false);
        assert_eq!(disabled.len(), 1);
        assert_eq!(disabled[0].name, "beta.exe");
        assert!(disabled[0].is_disabled);
    }

    #[test]
    fn monogram_uses_first_two_alnum_chars() {
        assert_eq!(monogram_initials("chrome.exe"), "CH");
        assert_eq!(monogram_initials("System"), "SY");
    }

    #[test]
    fn system_hosts_use_neutral_glyph_and_apps_keep_monograms() {
        assert!(is_system_host_name("svchost.exe"));
        assert!(is_system_host_name("System"));
        assert!(is_system_host_name("[System Process]"));
        assert!(is_system_host_name("Idle"));
        assert!(is_system_host_name("CSRSS.EXE"));
        assert!(is_system_host_name("Memory Compression"));
        assert!(!is_system_host_name("explorer.exe"));
        assert!(!is_system_host_name("chrome.exe"));
    }

    #[test]
    fn icon_key_normalization_and_basename_fallback_work() {
        let keys = [
            r"c:\program files\bravesoftware\brave-browser\application\brave.exe",
            r"c:\users\demo\appdata\local\programs\editor\editor.exe",
        ];
        // Normalization strips quotes, \\?\ prefix, and slash differences.
        assert_eq!(
            normalize_icon_key(r#" "\\?\C:/Program Files/BraveSoftware/Brave-Browser/Application/brave.exe" "#),
            keys[0]
        );
        // Exact match wins when full path is provided.
        assert_eq!(
            resolve_icon_key(keys.iter().copied(), r"\\?\C:/Program Files/BraveSoftware/Brave-Browser/Application/brave.exe", "brave.exe"),
            Some(keys[0])
        );
        // Events / paused views with empty path still match by case-insensitive basename!
        assert_eq!(
            resolve_icon_key(keys.iter().copied(), "", "BRAVE.EXE"),
            Some(keys[0])
        );
        // Synthetic placeholder path with basename only still matches loaded icon.
        assert_eq!(
            resolve_icon_key(keys.iter().copied(), "editor.exe", "editor.exe"),
            Some(keys[1])
        );
        // Truly unknown executable falls back cleanly to None (monogram).
        assert_eq!(resolve_icon_key(keys.iter().copied(), "", "missing.exe"), None);
    }

    #[test]
    fn icon_requests_dedupe_paths_until_resolved() {
        let mut state = ProcessTableState::default();
        let procs = vec![
            proc_rec(1, 0, 10, r"C:\Apps\a.exe"),
            proc_rec(2, 0, 20, r"C:\Apps\A.EXE"),
            proc_rec(3, 0, 30, "System"),
        ];
        let first = state.collect_missing_icon_requests(&procs);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].pid, 1);
        assert_eq!(first[0].path, r"C:\Apps\a.exe");

        state.icon_textures.insert(r"c:\apps\a.exe".to_string(), None);
        assert!(state.collect_missing_icon_requests(&procs).is_empty());
    }

    #[test]
    fn ifeo_block_lookup_and_reg_parser_match_garud_probe() {
        let reg_out = "\
HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\garud-probe.exe\n\
    Debugger    REG_SZ    C:\\WINDOWS\\System32\\cmd.exe /c exit\n\
\n\
HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\other.exe\n\
    Debugger    REG_SZ    C:\\Tools\\mydbg.exe\n\
";
        let mut parsed = parse_garud_ifeo_blocks(reg_out);
        assert!(parsed.contains("garud-probe.exe"));
        assert!(!parsed.contains("other.exe"));
        assert!(is_app_ifeo_blocked(r"D:\Temp\garud-probe.exe", &parsed));
        assert!(is_app_ifeo_blocked("GARUD-PROBE.EXE", &parsed));
        assert!(!is_app_ifeo_blocked(r"D:\Temp\other.exe", &parsed));

        // Flipping back to unblocked removes lookup match immediately.
        parsed.remove("garud-probe.exe");
        assert!(!is_app_ifeo_blocked(r"D:\Temp\garud-probe.exe", &parsed));
    }

    #[test]
    fn confirm_arm_step_requires_second_click_for_same_row_and_action() {
        let mut armed = None;
        let k1 = (100, 1);
        let k2 = (200, 1);
        assert!(!confirm_arm_step(&mut armed, k1, RowMenuAction::EndTask));
        assert_eq!(armed, Some((k1, RowMenuAction::EndTask)));
        // Different action resets arming without firing.
        assert!(!confirm_arm_step(&mut armed, k1, RowMenuAction::EndTree));
        assert_eq!(armed, Some((k1, RowMenuAction::EndTree)));
        // Different row resets arming without firing.
        assert!(!confirm_arm_step(&mut armed, k2, RowMenuAction::EndTree));
        // Second click on same (row, action) executes and clears.
        assert!(confirm_arm_step(&mut armed, k2, RowMenuAction::EndTree));
        assert_eq!(armed, None);
    }

    #[test]
    fn menu_anchor_clamps_to_viewport_edges_and_frozen_order_holds() {
        let vp = egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(520.0, 480.0));
        let sz = egui::vec2(196.0, 260.0);

        // Left/top overshoot clamps inside 8 px margin.
        assert_eq!(clamp_menu_anchor(egui::pos2(-20.0, -10.0), sz, vp), egui::pos2(8.0, 8.0));
        // Right/bottom overshoot clamps cleanly inside viewport.
        assert_eq!(clamp_menu_anchor(egui::pos2(500.0, 460.0), sz, vp), egui::pos2(316.0, 212.0));
        // Mid-screen position stays untouched.
        assert_eq!(clamp_menu_anchor(egui::pos2(120.0, 100.0), sz, vp), egui::pos2(120.0, 100.0));

        // Frozen row order holds target rows steady even when live sort order changes.
        let p1 = proc_rec(1, 0, 10, r"C:\Apps\a.exe");
        let p2 = proc_rec(2, 0, 20, r"C:\Apps\b.exe");
        let p3 = proc_rec(3, 0, 30, r"C:\Apps\c.exe");
        let by_pid = HashMap::new();
        let rules = RuleSet::new_empty();
        let state = ProcessTableState::default();
        let procs = [p3, p1, p2];
        let mut live_rows =
            build_grouped_rows(&procs, &by_pid, &rules, &[], "", MetricTab::Cpu, &state, false);
        let frozen = vec![(1, 10), (2, 20)];
        apply_frozen_row_order(&mut live_rows, &frozen);
        assert_eq!(live_rows[0].key, (1, 10));
        assert_eq!(live_rows[1].key, (2, 20));
        assert_eq!(live_rows[2].key, (3, 30));
    }
}
