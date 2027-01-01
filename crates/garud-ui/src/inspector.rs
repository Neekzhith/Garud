//! Slide-out right-side inspector drawer for technical details, live sockets,
//! firewall rules, offline app info, file locks, and hold-to-confirm actions.
//!
//! Layout guarantees:
//! - Single source of truth for panel width (`inspector_width_bounds`).
//! - `show_separator_line(false)` so `Panel::right` adds zero hidden outer margin.
//! - Header, tab bar, and compact Actions strip stay pinned above the ScrollArea.
//! - Every scroll-body child reads `body_w` from *inside* `ScrollArea::vertical()`
//!   (already excluding any scrollbar width) and never uses `set_min_width` to
//!   force growth, breaking `egui::Panel::right` / `ScrollArea` feedback loops.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use core_ipc::{
    is_protected_process, rule_matches, AppInsight, AppRule, AutoPriority, AutoRule, EventKind,
    EventPin, FileLockInfo, FirewallMode, IntegrityLevel, ProcessRecord, ProcessSample, RuleSet,
    RuleTarget, SignatureStatus, SocketProtocol, SocketRecord, TelemetryFrame,
};

use crate::lanes::format_local_clock;
use crate::motion::{self, ActionProgress};
use crate::pipe_client::{Background, UiCommand};
use crate::process_table::{
    firewall_mode_label, matching_rule, paint_app_badge_sized, process_name, rule_id_for_path,
    ProcessKey, SparklineHistory,
};
use crate::theme::{type_scale, StatusPillKind, Theme};

const CARD_PAD_X: i8 = 10;
const CARD_PAD_Y: i8 = 7;
const CARD_STROKE: f32 = 1.0;
/// `CARD_PAD_X * 2 + CARD_STROKE * 2`.
const CARD_CHROME_W: f32 = (CARD_PAD_X as f32) * 2.0 + CARD_STROKE * 2.0;

const PANEL_PAD_X: i8 = 10;
const PANEL_PAD_Y: i8 = 10;
const PANEL_STROKE: f32 = 1.0;

const KV_LABEL_MAX_W: f32 = 108.0;
const KV_COL_GAP: f32 = 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorTab {
    Details,
    Sockets,
    Firewall,
    Insights,
    FileLocks,
    Internals,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InternalsSection {
    Modules,
    Privileges,
    Handles,
}

/// Result returned from rendering the inspector drawer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectorOutcome {
    pub keep_open: bool,
    pub select_process: Option<ProcessKey>,
    pub mute_alerts: Option<String>,
}

/// Computes `(min_w, default_w, max_w)` for the right-side Inspector drawer.
///
/// - On windows `>= 980 px`: `min = 340`, `default = 400`, `max = min(520, win_w * 0.46)`
///   (and never squeezes the main dashboard below `500 px`).
/// - On narrow/snapped windows (`< 980 px`): scales down cleanly so the drawer
///   never overflows the viewport.
pub(crate) fn inspector_width_bounds(win_w: f32) -> (f32, f32, f32) {
    let safe_win = win_w.max(320.0);
    if safe_win >= 980.0 {
        let cap_by_ratio = (safe_win * 0.46).min(520.0);
        let cap_by_main = (safe_win - 500.0).max(340.0);
        let max_w = cap_by_ratio.min(cap_by_main).max(340.0);
        let min_w = 340.0_f32.min(max_w);
        let default_w = 400.0_f32.clamp(min_w, max_w);
        (min_w, default_w, max_w)
    } else {
        let max_w = (safe_win * 0.62).clamp(240.0, 420.0);
        let min_w = 240.0_f32.min(max_w);
        let default_w = (safe_win * 0.48).clamp(min_w, max_w);
        (min_w, default_w, max_w)
    }
}

pub struct InspectorState {
    pub tab: InspectorTab,
    pub fw_draft_path: String,
    pub fw_mode: FirewallMode,
    pub fw_enabled: bool,
    pub fw_match_publisher: bool,
    pub fw_targets: Vec<RuleTarget>,
    pub fw_target_kind: usize,
    pub fw_target_input: String,
    pub fw_validation_error: Option<String>,
    pub lock_path_input: String,
    pub loading_sockets: bool,
    pub loading_insights: bool,
    pub loading_locks: bool,
    pub sockets_btn: ActionProgress,
    pub rule_btn: ActionProgress,
    pub insights_btn: ActionProgress,
    pub locks_btn: ActionProgress,
    /// Persistent Pause/Resume hint per PID so switching processes keeps state.
    pub paused_pids: std::collections::HashSet<u32>,
    /// Last error from launching native Windows File Properties.
    pub props_error: Option<String>,
    /// Draft state for per-app Priority / Affinity / EcoQoS rule.
    pub perf_draft_path: String,
    pub perf_priority: Option<AutoPriority>,
    pub perf_ecoqos: bool,
    pub perf_affinity_hex: String,
    pub perf_error: Option<String>,
    /// On-demand Internals tab state (`DLLs | Privileges | Handles`).
    pub internals_section: InternalsSection,
    pub modules_cache: Option<(u32, Vec<core_ipc::LoadedModuleInfo>)>,
    pub privileges_cache: Option<(u32, Vec<core_ipc::TokenPrivilegeInfo>)>,
    pub handles_cache: Option<(u32, Vec<core_ipc::ProcessHandleInfo>)>,
    pub loading_modules: bool,
    pub loading_privileges: bool,
    pub loading_handles: bool,
}

impl Default for InspectorState {
    fn default() -> Self {
        Self {
            tab: InspectorTab::Details,
            fw_draft_path: String::new(),
            fw_mode: FirewallMode::AllowAll,
            fw_enabled: true,
            fw_match_publisher: false,
            fw_targets: Vec::new(),
            fw_target_kind: 0,
            fw_target_input: String::new(),
            fw_validation_error: None,
            lock_path_input: String::new(),
            loading_sockets: false,
            loading_insights: false,
            loading_locks: false,
            sockets_btn: ActionProgress::Idle,
            rule_btn: ActionProgress::Idle,
            insights_btn: ActionProgress::Idle,
            locks_btn: ActionProgress::Idle,
            paused_pids: std::collections::HashSet::new(),
            props_error: None,
            perf_draft_path: String::new(),
            perf_priority: None,
            perf_ecoqos: false,
            perf_affinity_hex: String::new(),
            perf_error: None,
            internals_section: InternalsSection::Modules,
            modules_cache: None,
            privileges_cache: None,
            handles_cache: None,
            loading_modules: false,
            loading_privileges: false,
            loading_handles: false,
        }
    }
}

impl InspectorState {
    pub fn sync_for_process(&mut self, record: &ProcessRecord, rules: &RuleSet) {
        if !self.fw_draft_path.eq_ignore_ascii_case(&record.image_path) {
            self.fw_draft_path = record.image_path.clone();
            if let Some(rule) = matching_rule(rules, &record.image_path) {
                self.fw_mode = rule.mode;
                self.fw_enabled = rule.enabled;
                self.fw_match_publisher = rule.match_publisher;
                self.fw_targets = rule.blocked.clone();
            } else {
                self.fw_mode = FirewallMode::AllowAll;
                self.fw_enabled = true;
                self.fw_match_publisher = false;
                self.fw_targets.clear();
            }
            self.fw_validation_error = None;
            self.props_error = None;
            if self.lock_path_input.is_empty() {
                self.lock_path_input = record.image_path.clone();
            }
        }
    }

    pub fn sync_perf_rule(&mut self, record: &ProcessRecord, auto_rules: &[AutoRule]) {
        if !self.perf_draft_path.eq_ignore_ascii_case(&record.image_path) {
            self.perf_draft_path = record.image_path.clone();
            self.perf_error = None;
            let name = process_name(&record.image_path);
            if let Some(rule) = auto_rules.iter().find(|r| {
                r.exe.eq_ignore_ascii_case(name)
                    || r.path
                        .as_deref()
                        .is_some_and(|p| p.eq_ignore_ascii_case(&record.image_path))
            }) {
                self.perf_priority = rule.priority;
                self.perf_ecoqos = rule.ecoqos;
                self.perf_affinity_hex = rule
                    .affinity
                    .map(|m| format!("0x{m:X}"))
                    .unwrap_or_default();
            } else {
                self.perf_priority = None;
                self.perf_ecoqos = false;
                self.perf_affinity_hex.clear();
            }
        }
    }
}

/// Renders the right-side inspector drawer.
#[allow(clippy::too_many_arguments)]
pub fn render_inspector_drawer(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    record: &ProcessRecord,
    all_processes: &[ProcessRecord],
    sample: Option<&ProcessSample>,
    _sparklines: &SparklineHistory,
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    _ram_total_bytes: u64,
    rules: &RuleSet,
    auto_rules: &[AutoRule],
    sockets: &[SocketRecord],
    services: &[core_ipc::ServiceInfo],
    events: &[EventPin],
    insight: Option<&AppInsight>,
    file_locks: Option<&(String, Vec<FileLockInfo>)>,
    feedback: Option<&(String, bool)>,
    active_frame: Option<&TelemetryFrame>,
    paused_ts_ms: Option<i64>,
    disabled_apps: &std::collections::HashSet<String>,
    disabled_publishers: &std::collections::HashSet<String>,
    background: &Background,
) -> InspectorOutcome {
    let mut keep_open = true;
    let mut select_process: Option<ProcessKey> = None;
    let mut mute_alerts: Option<String> = None;

    state.sync_perf_rule(record, auto_rules);
    let is_suspended = sample
        .map(|s| {
            if s.is_suspended {
                state.paused_pids.insert(record.pid);
            } else if !state.paused_pids.contains(&record.pid) {
                return false;
            }
            s.is_suspended
        })
        .unwrap_or_else(|| state.paused_pids.contains(&record.pid));

    let name = process_name(&record.image_path);
    let protected = is_system_protected(record, name);
    let ecoqos = auto_rules.iter().any(|rule| {
        rule.ecoqos && rule_matches(rule, name, &record.image_path, record.publisher.as_deref())
    });
    let fw_mode = matching_rule(rules, &record.image_path)
        .map(|r| r.mode)
        .unwrap_or(FirewallMode::AllowAll);

    let sock_count = sockets.iter().filter(|s| s.pid == record.pid).count();
    let lock_count = file_locks.map(|(_, locks)| locks.len());

    let avail_w = ui.available_width();
    let (min_w, default_w, max_w) = inspector_width_bounds(avail_w);

    let avail_win_w = ui.ctx().content_rect().width();
    let is_modal = avail_win_w < 720.0;
    let mut modal_close = false;
    if is_modal {
        // Narrow window (< 720 logical px): render a dim-scrim modal overlay sheet
        // instead of squeezing the main dashboard below usable width.
        let screen = ui.ctx().content_rect();
        egui::Area::new(egui::Id::unique("inspector_modal_scrim"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .show(ui.ctx(), |ui| {
                let (_, scrim_resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    screen,
                    egui::CornerRadius::ZERO,
                    theme.palette.tokens.canvas.gamma_multiply(0.68),
                );
                if scrim_resp.clicked() {
                    modal_close = true;
                }
            });
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            modal_close = true;
        }
    }

    let modal_w = (avail_win_w - 20.0).clamp(280.0, 480.0);
    let draw_panel_body = |ui: &mut egui::Ui, outcome: &mut InspectorOutcome| {
        let inner_w = ui.available_width().max(120.0);
        ui.set_max_width(inner_w);
        let _ = outcome;
    };
    let _ = draw_panel_body;

    if is_modal {
        let screen = ui.ctx().content_rect();
        let modal_h = (screen.height() - 40.0).max(240.0);
        let mut out = InspectorOutcome {
            keep_open: !modal_close,
            select_process: None,
            mute_alerts: None,
        };
        if modal_close {
            return out;
        }
        egui::Area::new(egui::Id::unique("inspector_modal_sheet"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ui.ctx(), |ui| {
                egui::Frame::NONE
                    .fill(theme.palette.tokens.elevated)
                    .stroke(egui::Stroke::new(PANEL_STROKE, theme.palette.tokens.border))
                    .corner_radius(egui::CornerRadius::same(theme.palette.tokens.radius as u8))
                    .inner_margin(egui::Margin::symmetric(PANEL_PAD_X, PANEL_PAD_Y))
                    .show(ui, |ui| {
                        ui.set_width(modal_w);
                        ui.set_max_height(modal_h);
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(name)
                                    .size(type_scale::SECTION)
                                    .color(theme.palette.text)
                                    .strong(),
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button("×").on_hover_text("Close (Esc)").clicked() {
                                    out.keep_open = false;
                                }
                            });
                        });
                        ui.label(
                            egui::RichText::new(format!("PID {} · {}", record.pid, record.image_path))
                                .monospace()
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary),
                        );
                        ui.add_space(6.0);
                        egui::ScrollArea::vertical()
                            .id_salt("inspector_modal_scroll")
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                let body_w = ui.available_width().max(120.0);
                                let (parent_sel, open_fw, mute_req) = render_details_tab(
                                    ui,
                                    theme,
                                    body_w,
                                    state,
                                    record,
                                    all_processes,
                                    sample,
                                    protected,
                                    auto_rules,
                                    fw_mode,
                                    insight,
                                    events,
                                    active_frame,
                                    paused_ts_ms,
                                    background,
                                );
                                if let Some(p) = parent_sel {
                                    out.select_process = Some(p);
                                }
                                if open_fw {
                                    state.tab = InspectorTab::Firewall;
                                }
                                if let Some(m) = mute_req {
                                    out.mute_alerts = Some(m);
                                }
                            });
                    });
            });
        return out;
    }

    egui::Panel::right("inspector_drawer")
        .resizable(true)
        .show_separator_line(false)
        .default_size(default_w)
        .min_size(min_w)
        .max_size(max_w)
        .frame(
            egui::Frame::NONE
                .fill(theme.palette.tokens.elevated)
                .stroke(egui::Stroke::new(PANEL_STROKE, theme.palette.tokens.border))
                .inner_margin(egui::Margin::symmetric(PANEL_PAD_X, PANEL_PAD_Y)),
        )
        .show(ui, |ui| {
            // Read the exact inner width allocated by Panel::right (already minus
            // frame padding and stroke). Never widen past this value.
            let inner_w = ui.available_width().max(120.0);
            ui.set_max_width(inner_w);

            // 1. Pinned Header
            if !render_pinned_header(
                ui,
                theme,
                inner_w,
                record,
                name,
                protected,
                ecoqos,
                fw_mode,
                icon_textures,
            ) {
                keep_open = false;
            }

            if let Some((msg, is_err)) = feedback {
                ui.add_space(5.0);
                render_feedback_banner(ui, theme, inner_w, msg, *is_err);
            }

            // 2. Pinned Tab Bar
            ui.add_space(6.0);
            render_pinned_tabs(ui, theme, state, inner_w, record, sock_count, lock_count, background);

            // 3. Pinned Actions Strip (always visible on every tab)
            let is_app_disabled =
                crate::process_table::is_app_ifeo_blocked(&record.image_path, disabled_apps);
            let is_pub_disabled = clean_publisher(record).is_some_and(|p| {
                disabled_publishers.contains(&p.trim().to_ascii_lowercase())
            });
            ui.add_space(6.0);
            render_pinned_actions_strip(
                ui,
                theme,
                state,
                inner_w,
                record,
                protected,
                is_suspended,
                is_app_disabled,
                is_pub_disabled,
                name,
                background,
            );

            ui.add_space(6.0);

            // 4. Scrollable tab body
            egui::ScrollArea::vertical()
                .id_salt("inspector_body_vscroll")
                .auto_shrink([false, false])
                .hscroll(false)
                .show(ui, |ui| {
                    // CRITICAL: read `body_w` from *inside* the ScrollArea so any
                    // active vertical scrollbar width is already subtracted.
                    let body_w = ui.available_width().max(100.0);
                    ui.set_max_width(body_w);

                    match state.tab {
                        InspectorTab::Details => {
                            let (parent_sel, open_fw, mute_req) = render_details_tab(
                                ui,
                                theme,
                                body_w,
                                state,
                                record,
                                all_processes,
                                sample,
                                protected,
                                auto_rules,
                                fw_mode,
                                insight,
                                events,
                                active_frame,
                                paused_ts_ms,
                                background,
                            );
                            if !services.is_empty() {
                                ui.add_space(6.0);
                                section_card(ui, theme, body_w, "Windows Services", |ui, _| {
                                    for svc in services {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                egui::RichText::new(&svc.name)
                                                    .monospace()
                                                    .size(type_scale::LABEL)
                                                    .color(theme.palette.text)
                                                    .strong(),
                                            );
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "· {} ({})",
                                                    svc.display_name, svc.state
                                                ))
                                                .size(type_scale::MICRO)
                                                .color(theme.palette.text_secondary),
                                            );
                                        });
                                    }
                                });
                            }
                            select_process = parent_sel;
                            if mute_req.is_some() {
                                mute_alerts = mute_req;
                            }
                            if open_fw {
                                state.tab = InspectorTab::Firewall;
                            }
                        }
                        InspectorTab::Sockets => {
                            render_sockets_tab(ui, theme, state, body_w, record.pid, sockets, background);
                        }
                        InspectorTab::Firewall => {
                            render_firewall_tab(
                                ui,
                                theme,
                                state,
                                body_w,
                                record,
                                rules,
                                protected,
                                background,
                            );
                        }
                        InspectorTab::Insights => {
                            render_insights_tab(
                                ui,
                                theme,
                                state,
                                body_w,
                                record,
                                insight,
                                background,
                            );
                        }
                        InspectorTab::FileLocks => {
                            render_file_locks_tab(
                                ui,
                                theme,
                                state,
                                body_w,
                                file_locks,
                                background,
                            );
                        }
                        InspectorTab::Internals => {
                            render_internals_tab(ui, theme, state, body_w, record.pid, background);
                        }
                    }
                });
        });

    InspectorOutcome {
        keep_open,
        select_process,
        mute_alerts,
    }
}

fn is_garud_own_binary(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "garud-daemon.exe" | "garud-ui.exe" | "garud.exe"
    )
}

fn is_system_protected(record: &ProcessRecord, name: &str) -> bool {
    (record.pid == 0 && record.end_time_ms.is_none())
        || record.pid == 4
        || is_protected_process(&record.image_path)
        || is_garud_own_binary(name)
        || name.eq_ignore_ascii_case("Secure System")
        || name.eq_ignore_ascii_case("Registry")
        || name.eq_ignore_ascii_case("Memory Compression")
}

fn clean_publisher(record: &ProcessRecord) -> Option<&str> {
    record
        .publisher
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "_")
}

/// Pinned header: icon, process name, PID, status pills, and close button.
/// Uses exact horizontal budget math with zero `right_to_left` overflow.
#[allow(clippy::too_many_arguments)]
fn render_pinned_header(
    ui: &mut egui::Ui,
    theme: &Theme,
    row_w: f32,
    record: &ProcessRecord,
    name: &str,
    protected: bool,
    ecoqos: bool,
    fw_mode: FirewallMode,
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
) -> bool {
    let mut keep_open = true;
    let icon_sz = 28.0;
    let close_sz = 24.0;
    let gap = 6.0;
    let center_w = (row_w - icon_sz - close_sz - gap * 2.0).max(60.0);

    ui.allocate_ui_with_layout(
        egui::vec2(row_w, 0.0),
        egui::Layout::left_to_right(egui::Align::TOP),
        |ui| {
            ui.set_max_width(row_w);
            ui.spacing_mut().item_spacing.x = gap;

            paint_app_badge_sized(
                ui,
                theme,
                icon_textures,
                &record.image_path,
                name,
                record.end_time_ms.is_some(),
                icon_sz,
            );

            ui.allocate_ui_with_layout(
                egui::vec2(center_w, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_max_width(center_w);
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(name)
                                .size(type_scale::TITLE)
                                .color(theme.palette.text)
                                .strong(),
                        )
                        .truncate(),
                    )
                    .on_hover_text(name);

                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = egui::vec2(4.0, 2.0);
                        small_chip(
                            ui,
                            theme,
                            &format!("PID {}", record.pid),
                            theme.palette.accent,
                            true,
                        );
                        if protected {
                            theme.status_pill(ui, StatusPillKind::System);
                        } else {
                            match record.signature {
                                SignatureStatus::Verified => {
                                    theme.status_pill(ui, StatusPillKind::Verified)
                                }
                                SignatureStatus::Unsigned => {
                                    theme.status_pill(ui, StatusPillKind::Unknown)
                                }
                                SignatureStatus::Invalid => {
                                    theme.status_pill(ui, StatusPillKind::Blocked)
                                }
                            }
                        }
                        match fw_mode {
                            FirewallMode::LanOnly => theme.status_pill(ui, StatusPillKind::LanOnly),
                            FirewallMode::BlockInternet | FirewallMode::BlockRemoteEndpoint => {
                                theme.status_pill(ui, StatusPillKind::Blocked)
                            }
                            FirewallMode::AllowAll => {}
                        }
                        if ecoqos {
                            theme.status_pill(ui, StatusPillKind::EcoQos);
                        }
                    });
                },
            );

            let (close_rect, close_resp) =
                ui.allocate_exact_size(egui::vec2(close_sz, close_sz), egui::Sense::click());
            if close_resp.hovered() {
                ui.painter().rect_filled(
                    close_rect,
                    egui::CornerRadius::same(6),
                    theme.hover_fill(),
                );
            }
            let c = close_rect.center();
            let r = 4.5;
            let fg = if close_resp.hovered() {
                theme.palette.text
            } else {
                theme.palette.text_secondary
            };
            let stroke = egui::Stroke::new(1.4, fg);
            ui.painter()
                .line_segment([egui::pos2(c.x - r, c.y - r), egui::pos2(c.x + r, c.y + r)], stroke);
            ui.painter()
                .line_segment([egui::pos2(c.x + r, c.y - r), egui::pos2(c.x - r, c.y + r)], stroke);
            if close_resp.on_hover_text("Close inspector").clicked() {
                keep_open = false;
            }
        },
    );

    keep_open
}

fn render_feedback_banner(ui: &mut egui::Ui, theme: &Theme, outer_w: f32, msg: &str, is_err: bool) {
    let color = if is_err {
        theme.palette.danger
    } else {
        theme.palette.success
    };
    let text_w = (outer_w - 16.0).max(60.0);
    egui::Frame::NONE
        .fill(color.gamma_multiply(0.14))
        .corner_radius(theme.palette.tokens.radius)
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_max_width(text_w);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(msg)
                        .size(type_scale::LABEL)
                        .color(color),
                )
                .wrap(),
            );
        });
}

#[allow(clippy::too_many_arguments)]
fn render_pinned_tabs(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    outer_w: f32,
    record: &ProcessRecord,
    sock_count: usize,
    lock_count: Option<usize>,
    background: &Background,
) {
    let sockets_label = if sock_count > 0 {
        format!("Sockets ({sock_count})")
    } else {
        "Sockets".to_string()
    };
    let locks_label = match lock_count {
        Some(n) if n > 0 => format!("Locks ({n})"),
        _ => "Locks".to_string(),
    };

    let prev_tab = state.tab;
    egui::ScrollArea::horizontal()
        .id_salt("inspector_tabs_hscroll")
        .auto_shrink([false, true])
        .max_width(outer_w)
        .show(ui, |ui| {
            motion::segmented_pills(
                ui,
                theme,
                "inspector_tabs",
                &mut state.tab,
                &[
                    ("Details", InspectorTab::Details),
                    (sockets_label.as_str(), InspectorTab::Sockets),
                    ("Firewall", InspectorTab::Firewall),
                    ("Info", InspectorTab::Insights),
                    (locks_label.as_str(), InspectorTab::FileLocks),
                    ("Internals", InspectorTab::Internals),
                ],
            );
        });

    if state.tab != prev_tab {
        match state.tab {
            InspectorTab::Sockets => {
                state.loading_sockets = true;
                state.sockets_btn.trigger();
                background.send(UiCommand::FetchSockets);
            }
            InspectorTab::Insights => {
                state.loading_insights = true;
                state.insights_btn.trigger();
                background.send(UiCommand::FetchAppInsights {
                    path: record.image_path.clone(),
                });
            }
            InspectorTab::Internals => {
                fetch_internals_section(state, record.pid, background);
            }
            _ => {}
        }
    }
}

/// Compact Actions strip pinned directly beneath the tabs so controls stay
/// visible on every tab without scrolling. Buttons span the full strip width
/// equally (wrapping into two even rows only on very narrow snapped widths).
#[allow(clippy::too_many_arguments)]
fn render_pinned_actions_strip(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    outer_w: f32,
    record: &ProcessRecord,
    protected: bool,
    is_suspended: bool,
    is_app_disabled: bool,
    is_pub_disabled: bool,
    name: &str,
    background: &Background,
) {
    let pad_x: i8 = 8;
    let strip_inner_w = (outer_w - (pad_x as f32) * 2.0 - CARD_STROKE * 2.0)
        .floor()
        .max(60.0);

    egui::Frame::NONE
        .fill(theme.palette.tokens.card)
        .stroke(egui::Stroke::new(
            CARD_STROKE,
            theme.palette.tokens.border.gamma_multiply(0.75),
        ))
        .corner_radius(theme.palette.tokens.radius)
        .inner_margin(egui::Margin::symmetric(pad_x, 6))
        .show(ui, |ui| {
            ui.set_width(strip_inner_w);

            if protected {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new("Protected Windows process — controls disabled.")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    )
                    .wrap(),
                );
                return;
            }
            if record.end_time_ms.is_some() {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new("Exited — live controls (Pause, End Task, End Tree) disabled.")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                let publisher = clean_publisher(record).map(str::to_string);
                ui.horizontal_wrapped(|ui| {
                    if is_app_disabled {
                        if ui
                            .add(
                                egui::Button::new(
                                    egui::RichText::new("Unblock launch")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.success),
                                )
                                .fill(theme.palette.success.gamma_multiply(0.16))
                                .stroke(egui::Stroke::new(1.0, theme.palette.success.gamma_multiply(0.55)))
                                .corner_radius(egui::CornerRadius::same(7)),
                            )
                            .on_hover_text("Re-enable launches and safely remove Garud's IFEO block")
                            .clicked()
                        {
                            background.send(UiCommand::EnableApp {
                                image_name: name.to_string(),
                            });
                        }
                    } else if hold_to_confirm_sized(
                        ui,
                        theme,
                        ("block_app_exited", record.pid, name),
                        egui::vec2(104.0, 26.0),
                        crate::icons::Icon::Ban,
                        "Block launch",
                        "Blocking…",
                        "Hold ~0.6s to block this app from launching again",
                    ) {
                        background.send(UiCommand::DisableApp {
                            image_name: name.to_string(),
                        });
                    }
                    if let Some(pub_name) = &publisher {
                        if is_pub_disabled {
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new("Unblock Pub")
                                            .size(type_scale::LABEL)
                                            .color(theme.palette.success),
                                    )
                                    .fill(theme.palette.success.gamma_multiply(0.16))
                                    .stroke(egui::Stroke::new(1.0, theme.palette.success.gamma_multiply(0.55)))
                                    .corner_radius(egui::CornerRadius::same(7)),
                                )
                                .on_hover_text("Allow apps signed by this publisher to launch again")
                                .clicked()
                            {
                                background.send(UiCommand::EnablePublisher {
                                    publisher: pub_name.clone(),
                                });
                            }
                        } else if hold_to_confirm_sized(
                            ui,
                            theme,
                            ("block_pub_exited", record.pid, pub_name.as_str()),
                            egui::vec2(104.0, 26.0),
                            crate::icons::Icon::Ban,
                            "Block Pub",
                            "Blocking…",
                            "Hold ~0.6s to block apps signed by this publisher from launching",
                        ) {
                            background.send(UiCommand::DisablePublisher {
                                publisher: pub_name.clone(),
                            });
                        }
                    }
                });
                return;
            }

            let is_last_paused = is_suspended;
            let publisher = clean_publisher(record).map(str::to_string);
            let count = if publisher.is_some() { 5 } else { 4 };
            let gap = 5.0;
            let btn_h = 28.0;

            let mut render_slot = |ui: &mut egui::Ui, slot_idx: usize, w: f32| match slot_idx {
                0 => {
                    let (icon, label, tip, accent) = if !is_last_paused {
                        (
                            crate::icons::Icon::Pause,
                            "Pause",
                            "Suspend process threads",
                            theme.palette.accent,
                        )
                    } else {
                        (
                            crate::icons::Icon::Live,
                            "Resume",
                            "Resume suspended process threads",
                            theme.palette.success,
                        )
                    };
                    let (rect, resp) =
                        ui.allocate_exact_size(egui::vec2(w, btn_h), egui::Sense::click());
                    let bg = accent.gamma_multiply(if resp.hovered() { 0.28 } else { 0.20 });
                    ui.painter().rect(
                        rect,
                        egui::CornerRadius::same(7),
                        bg,
                        egui::Stroke::new(1.0, accent.gamma_multiply(0.50)),
                        egui::StrokeKind::Inside,
                    );
                    let galley = ui.painter().layout_no_wrap(
                        label.to_string(),
                        egui::FontId::proportional(type_scale::LABEL),
                        theme.palette.text,
                    );
                    let icon_sz = 11.5;
                    let icon_gap = 4.0;
                    let content_w = icon_sz + icon_gap + galley.size().x;
                    let start_x = rect.center().x - content_w * 0.5;
                    crate::icons::paint_icon(
                        ui.painter(),
                        egui::Rect::from_center_size(
                            egui::pos2(start_x + icon_sz * 0.5, rect.center().y),
                            egui::vec2(icon_sz, icon_sz),
                        ),
                        icon,
                        theme.palette.text,
                        1.25,
                    );
                    ui.painter().galley(
                        egui::pos2(
                            start_x + icon_sz + icon_gap,
                            rect.center().y - galley.size().y * 0.5,
                        ),
                        galley,
                        theme.palette.text,
                    );
                    if resp.on_hover_text(tip).clicked() {
                        if !is_last_paused {
                            state.paused_pids.insert(record.pid);
                            background.send(UiCommand::SuspendProcess { pid: record.pid });
                        } else {
                            state.paused_pids.remove(&record.pid);
                            background.send(UiCommand::ResumeProcess { pid: record.pid });
                        }
                    }
                }
                1 => {
                    if hold_to_confirm_sized(
                        ui,
                        theme,
                        ("end_task", record.pid),
                        egui::vec2(w, btn_h),
                        crate::icons::Icon::EndTask,
                        "End Task",
                        "Ending…",
                        "Click and hold (~0.6s) to terminate this process",
                    ) {
                        background.send(UiCommand::KillProcess { pid: record.pid });
                    }
                }
                2 => {
                    if hold_to_confirm_sized(
                        ui,
                        theme,
                        ("end_tree", record.pid),
                        egui::vec2(w, btn_h),
                        crate::icons::Icon::Tree,
                        "End Tree",
                        "Ending…",
                        "Click and hold (~0.6s) to terminate this process and its children",
                    ) {
                        background.send(UiCommand::KillTree { pid: record.pid });
                    }
                }
                3 => {
                    if is_app_disabled {
                        if ui
                            .add_sized(
                                egui::vec2(w, btn_h),
                                egui::Button::new(
                                    egui::RichText::new("Unblock")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.success),
                                )
                                .fill(theme.palette.success.gamma_multiply(0.16))
                                .stroke(egui::Stroke::new(1.0, theme.palette.success.gamma_multiply(0.55)))
                                .corner_radius(egui::CornerRadius::same(7)),
                            )
                            .on_hover_text("Re-enable launches and safely remove Garud's IFEO block")
                            .clicked()
                        {
                            background.send(UiCommand::EnableApp {
                                image_name: name.to_string(),
                            });
                        }
                    } else if hold_to_confirm_sized(
                        ui,
                        theme,
                        ("block_app", record.pid),
                        egui::vec2(w, btn_h),
                        crate::icons::Icon::Ban,
                        "Block",
                        "Blocking…",
                        "Hold ~0.6s to block this app from launching and close it. For network-only blocking, use the Firewall tab.",
                    ) {
                        background.send(UiCommand::DisableApp {
                            image_name: name.to_string(),
                        });
                    }
                }
                _ => {
                    if let Some(pub_name) = &publisher {
                        if is_pub_disabled {
                            if ui
                                .add_sized(
                                    egui::vec2(w, btn_h),
                                    egui::Button::new(
                                        egui::RichText::new("Unblock Pub")
                                            .size(type_scale::LABEL)
                                            .color(theme.palette.success),
                                    )
                                    .fill(theme.palette.success.gamma_multiply(0.16))
                                    .stroke(egui::Stroke::new(1.0, theme.palette.success.gamma_multiply(0.55)))
                                    .corner_radius(egui::CornerRadius::same(7)),
                                )
                                .on_hover_text("Allow apps signed by this publisher to launch again")
                                .clicked()
                            {
                                background.send(UiCommand::EnablePublisher {
                                    publisher: pub_name.clone(),
                                });
                            }
                        } else if hold_to_confirm_sized(
                            ui,
                            theme,
                            ("block_pub", record.pid),
                            egui::vec2(w, btn_h),
                            crate::icons::Icon::Ban,
                            "Block Pub",
                            "Blocking…",
                            "Hold ~0.6s to block apps signed by this publisher from launching",
                        ) {
                            background.send(UiCommand::DisablePublisher {
                                publisher: pub_name.clone(),
                            });
                        }
                    }
                }
            };

            let single_row_w = ((strip_inner_w - gap * (count - 1) as f32) / count as f32).floor();
            if single_row_w >= 62.0 {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for i in 0..count {
                        render_slot(ui, i, single_row_w);
                    }
                });
            } else {
                // Two equal rows on very narrow snapped widths (no clipping/overflow).
                let row1_count = 3.min(count);
                let row2_count = count - row1_count;
                let w1 = ((strip_inner_w - gap * (row1_count - 1) as f32) / row1_count as f32)
                    .floor()
                    .max(48.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    for i in 0..row1_count {
                        render_slot(ui, i, w1);
                    }
                });
                if row2_count > 0 {
                    ui.add_space(4.0);
                    let w2 = ((strip_inner_w - gap * (row2_count - 1) as f32) / row2_count as f32)
                        .floor()
                        .max(48.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for i in row1_count..count {
                            render_slot(ui, i, w2);
                        }
                    });
                }
            }
        });
}

fn hold_to_confirm_sized(
    ui: &mut egui::Ui,
    theme: &Theme,
    id_salt: impl std::hash::Hash + std::fmt::Debug,
    size: egui::Vec2,
    icon: crate::icons::Icon,
    label: &str,
    holding_label: &str,
    tip: &str,
) -> bool {
    const HOLD_SECS: f32 = 0.6;
    let id = ui.scope_id().with(id_salt);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click_and_drag());
    let is_down = resp.is_pointer_button_down_on();
    let (progress, triggered) = motion::step_hold_confirm(ui, id, is_down, HOLD_SECS);
    let active = is_down || progress > 0.0;

    let painter = ui.painter();
    let corner = egui::CornerRadius::same(7);
    let hovered = active || resp.hovered();
    let bg = if active {
        theme.palette.danger.gamma_multiply(0.24)
    } else if hovered {
        theme.palette.danger.gamma_multiply(0.20)
    } else {
        theme.palette.danger.gamma_multiply(0.11)
    };
    painter.rect(
        rect,
        corner,
        bg,
        egui::Stroke::new(
            if active { 1.5 } else { 1.0 },
            theme.palette.danger.gamma_multiply(if active { 0.85 } else if hovered { 0.45 } else { 0.28 }),
        ),
        egui::StrokeKind::Inside,
    );
    if active {
        // Immediate visible starter fill from frame 1 so holding never looks dead.
        let shown = progress.max(0.08);
        let fill_rect =
            egui::Rect::from_min_size(rect.min, egui::vec2(rect.width() * shown, rect.height()));
        painter.rect_filled(fill_rect, corner, theme.palette.danger.gamma_multiply(0.45));
    }
    let text = if active { holding_label } else { label };
    let fg = if active {
        theme.palette.text
    } else {
        theme.palette.danger
    };
    let galley = painter.layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(type_scale::LABEL),
        fg,
    );
    let icon_sz = 11.5;
    let icon_gap = 4.0;
    let content_w = icon_sz + icon_gap + galley.size().x;
    let start_x = rect.center().x - content_w * 0.5;
    if content_w <= rect.width() - 4.0 {
        crate::icons::paint_icon(
            painter,
            egui::Rect::from_center_size(
                egui::pos2(start_x + icon_sz * 0.5, rect.center().y),
                egui::vec2(icon_sz, icon_sz),
            ),
            icon,
            fg,
            1.25,
        );
        painter.galley(
            egui::pos2(
                start_x + icon_sz + icon_gap,
                rect.center().y - galley.size().y * 0.5,
            ),
            galley,
            fg,
        );
    } else {
        painter.galley(
            egui::pos2(
                rect.center().x - galley.size().x * 0.5,
                rect.center().y - galley.size().y * 0.5,
            ),
            galley,
            fg,
        );
    }
    resp.on_hover_text(tip);
    triggered
}

/// Bounded full-width card container. `outer_w` comes from *inside*
/// `ScrollArea::vertical()`, so `floor` ensures every card fills evenly right
/// up to the scrollbar padding without ever widening the panel.
fn section_card<R>(
    ui: &mut egui::Ui,
    theme: &Theme,
    outer_w: f32,
    title: &str,
    add_contents: impl FnOnce(&mut egui::Ui, f32) -> R,
) -> R {
    section_card_with_action(ui, theme, outer_w, title, |_ui| {}, add_contents)
}

fn fetch_internals_section(state: &mut InspectorState, pid: u32, background: &Background) {
    if pid == 0 {
        return;
    }
    match state.internals_section {
        InternalsSection::Modules => {
            state.loading_modules = true;
            background.send(UiCommand::FetchProcessModules { pid });
        }
        InternalsSection::Privileges => {
            state.loading_privileges = true;
            background.send(UiCommand::FetchProcessPrivileges { pid });
        }
        InternalsSection::Handles => {
            state.loading_handles = true;
            background.send(UiCommand::FetchProcessHandles { pid });
        }
    }
}

fn render_internals_tab(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    outer_w: f32,
    pid: u32,
    background: &Background,
) {
    let prev = state.internals_section;
    ui.horizontal_wrapped(|ui| {
        motion::segmented_pills(
            ui,
            theme,
            "inspector_internals_pills",
            &mut state.internals_section,
            &[
                ("DLLs", InternalsSection::Modules),
                ("Privileges", InternalsSection::Privileges),
                ("Handles", InternalsSection::Handles),
            ],
        );
        if ui
            .small_button("Refresh")
            .on_hover_text("Query live daemon data for this PID")
            .clicked()
        {
            fetch_internals_section(state, pid, background);
        }
    });
    if state.internals_section != prev {
        fetch_internals_section(state, pid, background);
    }
    ui.add_space(6.0);

    match state.internals_section {
        InternalsSection::Modules => {
            let items = state
                .modules_cache
                .as_ref()
                .filter(|(cached_pid, _)| *cached_pid == pid)
                .map(|(_, list)| list.as_slice());
            let title = match items {
                Some(list) => format!("Loaded DLLs ({})", list.len()),
                None => "Loaded DLLs".to_string(),
            };
            section_card(ui, theme, outer_w, &title, |ui, _| {
                if state.loading_modules {
                    ui.label(
                        egui::RichText::new("Loading modules…")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    );
                } else if let Some(list) = items {
                    if list.is_empty() {
                        ui.label(
                            egui::RichText::new("No modules reported.")
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary),
                        );
                    }
                    for m in list {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(&m.name)
                                    .monospace()
                                    .size(type_scale::LABEL)
                                    .color(theme.palette.text)
                                    .strong(),
                            )
                            .on_hover_text(format!(
                                "{}\nBase 0x{:X} · {} KB",
                                m.path,
                                m.base_addr,
                                m.size_bytes / 1024
                            ));
                            ui.label(
                                egui::RichText::new(format!("{} KB", m.size_bytes / 1024))
                                    .monospace()
                                    .size(type_scale::MICRO)
                                    .color(theme.palette.text_secondary),
                            );
                        });
                    }
                } else {
                    ui.label(
                        egui::RichText::new("Click Refresh to load modules for this PID.")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    );
                }
            });
        }
        InternalsSection::Privileges => {
            let items = state
                .privileges_cache
                .as_ref()
                .filter(|(cached_pid, _)| *cached_pid == pid)
                .map(|(_, list)| list.as_slice());
            let title = match items {
                Some(list) => format!("Token Privileges ({})", list.len()),
                None => "Token Privileges".to_string(),
            };
            section_card(ui, theme, outer_w, &title, |ui, _| {
                if state.loading_privileges {
                    ui.label(
                        egui::RichText::new("Loading privileges…")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    );
                } else if let Some(list) = items {
                    for p in list {
                        ui.horizontal(|ui| {
                            let col = if p.enabled {
                                theme.chart.net_down
                            } else {
                                theme.palette.text_secondary
                            };
                            ui.label(
                                egui::RichText::new(&p.name)
                                    .monospace()
                                    .size(type_scale::MICRO)
                                    .color(col),
                            );
                            ui.label(
                                egui::RichText::new(if p.enabled { "Enabled" } else { "Disabled" })
                                    .size(type_scale::MICRO)
                                    .color(col.gamma_multiply(0.85)),
                            );
                        });
                    }
                } else {
                    ui.label(
                        egui::RichText::new("Click Refresh to inspect token privileges.")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    );
                }
            });
        }
        InternalsSection::Handles => {
            let items = state
                .handles_cache
                .as_ref()
                .filter(|(cached_pid, _)| *cached_pid == pid)
                .map(|(_, list)| list.as_slice());
            let title = match items {
                Some(list) => format!("Open Handles ({})", list.len()),
                None => "Open Handles".to_string(),
            };
            section_card(ui, theme, outer_w, &title, |ui, _| {
                if state.loading_handles {
                    ui.label(
                        egui::RichText::new("Loading handles…")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    );
                } else if let Some(list) = items {
                    for h in list {
                        ui.label(
                            egui::RichText::new(format!("0x{:X} · {}", h.handle, h.object_type))
                                .monospace()
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary),
                        );
                    }
                } else {
                    ui.label(
                        egui::RichText::new("Click Refresh to list open handles (capped at 512).")
                            .size(type_scale::LABEL)
                            .color(theme.palette.text_secondary),
                    );
                }
            });
        }
    }
}

fn section_card_with_action<R>(
    ui: &mut egui::Ui,
    theme: &Theme,
    outer_w: f32,
    title: &str,
    header_action: impl FnOnce(&mut egui::Ui),
    add_contents: impl FnOnce(&mut egui::Ui, f32) -> R,
) -> R {
    let card_inner_w = (outer_w - CARD_CHROME_W).floor().max(60.0);
    egui::Frame::NONE
        .fill(theme.palette.tokens.card)
        .stroke(egui::Stroke::new(
            CARD_STROKE,
            theme.palette.tokens.border.gamma_multiply(0.75),
        ))
        .corner_radius(theme.palette.tokens.radius)
        .inner_margin(egui::Margin::symmetric(CARD_PAD_X, CARD_PAD_Y))
        .show(ui, |ui| {
            ui.set_width(card_inner_w);
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new(title)
                        .size(type_scale::SECTION)
                        .color(theme.palette.text)
                        .strong(),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), header_action);
            });
            ui.add_space(4.0);
            add_contents(ui, card_inner_w)
        })
        .inner
}

fn small_chip(
    ui: &mut egui::Ui,
    theme: &Theme,
    text: &str,
    accent: egui::Color32,
    mono: bool,
) {
    let mut rt = egui::RichText::new(text)
        .size(type_scale::MICRO)
        .color(accent);
    if mono {
        rt = rt.monospace();
    }
    egui::Frame::NONE
        .fill(accent.gamma_multiply(if theme.palette.is_dark { 0.14 } else { 0.11 }))
        .corner_radius(egui::CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(rt);
        });
}

/// Compact single-row key-value pair bounded strictly to `row_w`.
fn kv_row(
    ui: &mut egui::Ui,
    theme: &Theme,
    row_w: f32,
    key: &str,
    value: &str,
    mono: bool,
) {
    let label_w = KV_LABEL_MAX_W.min(row_w * 0.40);
    let val_w = (row_w - label_w - KV_COL_GAP).max(40.0);

    ui.allocate_ui_with_layout(
        egui::vec2(row_w, 0.0),
        egui::Layout::left_to_right(egui::Align::TOP),
        |ui| {
            ui.set_max_width(row_w);
            ui.spacing_mut().item_spacing.x = KV_COL_GAP;

            ui.allocate_ui_with_layout(
                egui::vec2(label_w, 0.0),
                egui::Layout::left_to_right(egui::Align::TOP),
                |ui| {
                    ui.set_max_width(label_w);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(key)
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary),
                        )
                        .truncate(),
                    );
                },
            );

            ui.allocate_ui_with_layout(
                egui::vec2(val_w, 0.0),
                egui::Layout::left_to_right(egui::Align::TOP),
                |ui| {
                    ui.set_max_width(val_w);
                    let display = if value.trim().is_empty() { "—" } else { value };
                    let mut rt = egui::RichText::new(display)
                        .size(type_scale::BODY)
                        .color(theme.palette.text);
                    if mono && display != "—" {
                        rt = rt.monospace();
                    }
                    ui.add(egui::Label::new(rt).wrap());
                },
            );
        },
    );
    ui.add_space(2.0);
}

/// Compact Execution row: label + inline `Open folder` / `Copy` buttons on the
/// header line, wrapped monospace value directly underneath (with full hover tooltip).
fn kv_exec_row(
    ui: &mut egui::Ui,
    theme: &Theme,
    row_w: f32,
    key: &str,
    value: &str,
    show_open_folder: bool,
) {
    let has_value = !value.trim().is_empty();
    let can_open = show_open_folder && has_value && value.contains('\\');
    let copy_w = if has_value { 44.0 } else { 0.0 };
    let open_w = if can_open { 74.0 } else { 0.0 };
    let btn_gap = if has_value && can_open { 4.0 } else { 0.0 };
    let buttons_w = copy_w + open_w + btn_gap;
    let label_w = (row_w - buttons_w - if buttons_w > 0.0 { 6.0 } else { 0.0 }).max(48.0);

    ui.allocate_ui_with_layout(
        egui::vec2(row_w, 0.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_max_width(row_w);
            ui.spacing_mut().item_spacing.x = 4.0;

            ui.allocate_ui_with_layout(
                egui::vec2(label_w, 0.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_max_width(label_w);
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(key)
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary),
                        )
                        .truncate(),
                    );
                },
            );

            if can_open {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Open folder")
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary),
                        )
                        .fill(theme.pill_track())
                        .stroke(egui::Stroke::NONE)
                        .corner_radius(egui::CornerRadius::same(5)),
                    )
                    .on_hover_text("Reveal executable in File Explorer")
                    .clicked()
                {
                    let _ = std::process::Command::new("explorer.exe")
                        .arg(format!("/select,{value}"))
                        .spawn();
                }
            }

            if has_value {
                if ui
                    .add(
                        egui::Button::new(
                            egui::RichText::new("Copy")
                                .size(type_scale::MICRO)
                                .color(theme.palette.text_secondary),
                        )
                        .fill(theme.pill_track())
                        .stroke(egui::Stroke::NONE)
                        .corner_radius(egui::CornerRadius::same(5)),
                    )
                    .on_hover_text(format!("Copy {key}"))
                    .clicked()
                {
                    ui.ctx().copy_text(value.to_string());
                }
            }
        },
    );

    let display = if has_value { value } else { "—" };
    ui.allocate_ui_with_layout(
        egui::vec2(row_w, 0.0),
        egui::Layout::left_to_right(egui::Align::TOP),
        |ui| {
            ui.set_max_width(row_w);
            ui.add(
                egui::Label::new(
                    egui::RichText::new(display)
                        .monospace()
                        .size(type_scale::BODY)
                        .color(theme.palette.text),
                )
                .wrap(),
            )
            .on_hover_text(if has_value { value } else { "Not available" });
        },
    );
    ui.add_space(4.0);
}

/// Paints a crisp centered metric tile directly with `egui::Painter` so equal
/// columns never overflow `card_w`.
fn paint_metric_tile(
    ui: &mut egui::Ui,
    theme: &Theme,
    tile_w: f32,
    tile_h: f32,
    label: &str,
    value: &str,
    sub: Option<&str>,
    tip: &str,
    accent: egui::Color32,
) {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(tile_w, tile_h), egui::Sense::hover());
    let painter = ui.painter();
    let hovered = resp.hovered();

    painter.rect(
        rect,
        egui::CornerRadius::same(6),
        theme.palette.tokens.elevated,
        egui::Stroke::new(
            1.0,
            if hovered {
                accent.gamma_multiply(0.55)
            } else {
                theme.palette.tokens.border.gamma_multiply(0.60)
            },
        ),
        egui::StrokeKind::Inside,
    );

    let cx = rect.center().x;
    let label_col = if label.starts_with("GPU") {
        accent
    } else {
        theme.palette.text_secondary
    };
    painter.text(
        egui::pos2(cx, rect.min.y + 8.0),
        egui::Align2::CENTER_TOP,
        label,
        egui::FontId::proportional(type_scale::LABEL),
        label_col,
    );

    let val_y = if sub.is_some() {
        rect.center().y + 2.0
    } else {
        rect.center().y + 7.0
    };
    painter.text(
        egui::pos2(cx, val_y),
        egui::Align2::CENTER_CENTER,
        value,
        egui::FontId::monospace(type_scale::SECTION),
        if value == "—" {
            theme.palette.text_secondary
        } else {
            theme.palette.text
        },
    );

    if let Some(sub_txt) = sub {
        painter.text(
            egui::pos2(cx, rect.max.y - 6.0),
            egui::Align2::CENTER_BOTTOM,
            sub_txt,
            egui::FontId::monospace(type_scale::MICRO.min(10.0)),
            theme.palette.text_secondary.gamma_multiply(0.85),
        );
    }

    resp.on_hover_text(tip);
}

/// Returns active per-adapter GPU tiles `(label, value, tooltip, color)` for `pid`,
/// hiding idle adapters (`<= 0.05%`) so everyday apps stay compact.
fn active_gpu_tiles(
    theme: &Theme,
    sample: &ProcessSample,
    active_frame: Option<&TelemetryFrame>,
    pid: u32,
) -> Vec<(String, String, String, egui::Color32)> {
    let mut out = Vec::new();
    if let Some(frame) = active_frame {
        if !frame.peaks.gpu_adapters.is_empty() {
            for (idx, tasks) in frame.peaks.gpu_adapters.iter().enumerate() {
                let util: f64 = tasks
                    .iter()
                    .filter(|t| t.pid == pid && t.pid != 0)
                    .map(|t| t.value)
                    .sum();
                if util > 0.05 {
                    let accent = if idx % 2 == 0 {
                        theme.chart.gpu0
                    } else {
                        theme.chart.gpu1
                    };
                    let adapter_name = frame
                        .gpu
                        .adapters
                        .get(idx)
                        .map(|a| a.name.as_str())
                        .unwrap_or("GPU");
                    out.push((
                        format!("GPU {idx}"),
                        format!("{util:.1}%"),
                        format!("GPU {idx} ({adapter_name}): {util:.1}%"),
                        accent,
                    ));
                }
            }
            return out;
        }
    }
    if sample.gpu_percent > 0.05 {
        out.push((
            "GPU".to_string(),
            format!("{:.1}%", sample.gpu_percent),
            format!("Process GPU utilization: {:.1}%", sample.gpu_percent),
            theme.chart.gpu0,
        ));
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_details_tab(
    ui: &mut egui::Ui,
    theme: &Theme,
    body_w: f32,
    state: &mut InspectorState,
    record: &ProcessRecord,
    all_processes: &[ProcessRecord],
    sample: Option<&ProcessSample>,
    protected: bool,
    auto_rules: &[AutoRule],
    fw_mode: FirewallMode,
    insight: Option<&AppInsight>,
    events: &[EventPin],
    active_frame: Option<&TelemetryFrame>,
    paused_ts_ms: Option<i64>,
    background: &Background,
) -> (Option<ProcessKey>, bool, Option<String>) {
    let mut select_process: Option<ProcessKey> = None;
    let mut open_firewall = false;
    let mut mute_alerts: Option<String> = None;
    let loading_insights = state.loading_insights;

    // 1. Adaptive hardware metrics card (hides idle GPU 0 / GPU 1 tiles; aligned to paused tick).
    let card_title = match paused_ts_ms {
        Some(ts) => format!("Metrics (paused {})", format_local_clock(ts as f64 / 1000.0, true)),
        None => "Live metrics".to_string(),
    };
    section_card(ui, theme, body_w, &card_title, |ui, card_w| {
        if let Some(s) = sample {
            let gap = 6.0;
            let is_paused = paused_ts_ms.is_some();
            let narrow = card_w < 290.0;
            let tile_w3 = ((card_w - gap * 2.0) / 3.0).floor().max(52.0);
            let tile_w2 = ((card_w - gap) * 0.5).floor().max(60.0);

            let (ram_val, ram_tip) = if is_paused && s.ram_bytes == 0 {
                (
                    "—".to_string(),
                    "Memory WS not captured in this paused peak bucket".to_string(),
                )
            } else {
                let ram_mb = s.ram_bytes as f64 / (1024.0 * 1024.0);
                let val = if ram_mb >= 1024.0 {
                    format!("{:.2} GB", ram_mb / 1024.0)
                } else {
                    format!("{ram_mb:.0} MB")
                };
                let tip = match s.private_bytes {
                    Some(priv_b) => {
                        let priv_mb = priv_b as f64 / (1024.0 * 1024.0);
                        format!("WorkingSetSize: {val}\nPrivate commit: {priv_mb:.0} MB")
                    }
                    None => {
                        "Windows WorkingSetSize — resident physical RAM including shared DLLs & drivers"
                            .to_string()
                    }
                };
                (val, tip)
            };

            let disk_total = s
                .disk_read_bytes_per_sec
                .saturating_add(s.disk_write_bytes_per_sec);
            let disk_sub = (disk_total > 0 && !is_paused).then(|| {
                format!(
                    "R {} · W {}",
                    format_disk_rate(s.disk_read_bytes_per_sec),
                    format_disk_rate(s.disk_write_bytes_per_sec)
                )
            });
            let disk_tip = if is_paused {
                format!("Combined physical Disk I/O at paused tick: {}", format_disk_rate(disk_total))
            } else {
                format!(
                    "Read {} / Write {}",
                    format_disk_rate(s.disk_read_bytes_per_sec),
                    format_disk_rate(s.disk_write_bytes_per_sec)
                )
            };
            let (down_val, down_tip) = match s.net_down_bytes_per_sec {
                Some(d) => (
                    format_net_rate_units(d),
                    format!("Per-process download: {}", format_net_rate_units(d)),
                ),
                None => (
                    "—".to_string(),
                    "Per-process network attribution unavailable (requires elevated ETW session)"
                        .to_string(),
                ),
            };
            let (up_val, up_tip) = match s.net_up_bytes_per_sec {
                Some(u) if !is_paused || u > 0 => (
                    format_net_rate_units(u),
                    format!("Per-process upload: {}", format_net_rate_units(u)),
                ),
                Some(_) => (
                    "—".to_string(),
                    "Upload/download split is combined inside the paused peak bucket".to_string(),
                ),
                None => (
                    "—".to_string(),
                    "Per-process network attribution unavailable (requires elevated ETW session)"
                        .to_string(),
                ),
            };
            let gpu_tiles = active_gpu_tiles(theme, s, active_frame, record.pid);
            let tile_h = if disk_sub.is_some() { 60.0 } else { 54.0 };

            if narrow {
                // Narrow drawer: balanced 2-column rows for crisp readability.
                let all_tiles: Vec<(String, String, Option<String>, String, egui::Color32)> = {
                    let mut v = vec![
                        ("CPU".into(), format!("{:.1}%", s.cpu_percent), None, "Process CPU utilization".into(), theme.chart.cpu),
                        ("Memory (WS)".into(), ram_val, None, ram_tip, theme.chart.memory),
                        ("Disk".into(), format_disk_rate(disk_total), disk_sub, disk_tip, theme.chart.disk_read),
                        ("Download".into(), down_val, None, down_tip, theme.chart.net_down),
                        ("Upload".into(), up_val, None, up_tip, theme.chart.net_up),
                    ];
                    for (lbl, val, tip, col) in gpu_tiles {
                        v.push((lbl, val, None, tip, col));
                    }
                    v
                };
                for chunk in all_tiles.chunks(2) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        let w = if chunk.len() == 1 { card_w } else { tile_w2 };
                        for (lbl, val, sub, tip, col) in chunk {
                            paint_metric_tile(ui, theme, w, tile_h, lbl, val, sub.as_deref(), tip, *col);
                        }
                    });
                    ui.add_space(gap);
                }
            } else {
                // Row 1: CPU / Memory (WS) / Disk (3 equal tiles).
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    paint_metric_tile(
                        ui,
                        theme,
                        tile_w3,
                        tile_h,
                        "CPU",
                        &format!("{:.1}%", s.cpu_percent),
                        None,
                        "Process CPU utilization",
                        theme.chart.cpu,
                    );
                    paint_metric_tile(
                        ui,
                        theme,
                        tile_w3,
                        tile_h,
                        "Memory (WS)",
                        &ram_val,
                        None,
                        &ram_tip,
                        theme.chart.memory,
                    );
                    paint_metric_tile(
                        ui,
                        theme,
                        tile_w3,
                        tile_h,
                        "Disk",
                        &format_disk_rate(disk_total),
                        disk_sub.as_deref(),
                        &disk_tip,
                        theme.chart.disk_read,
                    );
                });
                ui.add_space(gap);
                // Adaptive Row 2 (+ optional Row 3) for Download, Upload, and 0 / 1 / 2 active GPUs.
                match gpu_tiles.len() {
                    0 => {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            paint_metric_tile(ui, theme, tile_w2, 54.0, "Download", &down_val, None, &down_tip, theme.chart.net_down);
                            paint_metric_tile(ui, theme, tile_w2, 54.0, "Upload", &up_val, None, &up_tip, theme.chart.net_up);
                        });
                    }
                    1 => {
                        let (glbl, gval, gtip, gcol) = &gpu_tiles[0];
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            paint_metric_tile(ui, theme, tile_w3, 54.0, "Download", &down_val, None, &down_tip, theme.chart.net_down);
                            paint_metric_tile(ui, theme, tile_w3, 54.0, "Upload", &up_val, None, &up_tip, theme.chart.net_up);
                            paint_metric_tile(ui, theme, tile_w3, 54.0, glbl, gval, None, gtip, *gcol);
                        });
                    }
                    _ => {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            paint_metric_tile(ui, theme, tile_w2, 54.0, "Download", &down_val, None, &down_tip, theme.chart.net_down);
                            paint_metric_tile(ui, theme, tile_w2, 54.0, "Upload", &up_val, None, &up_tip, theme.chart.net_up);
                        });
                        ui.add_space(gap);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            for (glbl, gval, gtip, gcol) in gpu_tiles.iter().take(2) {
                                paint_metric_tile(ui, theme, tile_w2, 54.0, glbl, gval, None, gtip, *gcol);
                            }
                        });
                    }
                }
            }
            ui.add_space(6.0);
        } else if paused_ts_ms.is_some() {
            ui.label(
                egui::RichText::new("No recorded activity for this process at the paused timestamp.")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
            ui.add_space(3.0);
        } else if record.end_time_ms.is_none() {
            ui.label(
                egui::RichText::new("No live sample available for this process.")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
            ui.add_space(3.0);
        }

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(5.0, 3.0);
            let fw_accent = match fw_mode {
                FirewallMode::AllowAll => theme.palette.text_secondary,
                FirewallMode::LanOnly => theme.chart.med_a,
                FirewallMode::BlockInternet | FirewallMode::BlockRemoteEndpoint => {
                    theme.palette.danger
                }
            };
            let fw_label = firewall_mode_label(fw_mode);
            let fw_btn = egui::Button::new(
                egui::RichText::new(fw_label)
                    .size(type_scale::MICRO)
                    .color(fw_accent),
            )
            .fill(fw_accent.gamma_multiply(if theme.palette.is_dark { 0.14 } else { 0.11 }))
            .stroke(egui::Stroke::new(1.0, fw_accent.gamma_multiply(0.28)))
            .corner_radius(egui::CornerRadius::same(6));
            let resp = ui
                .add(fw_btn)
                .on_hover_cursor(egui::CursorIcon::PointingHand)
                .on_hover_text("Open Firewall rules");
            if resp.clicked() {
                open_firewall = true;
            }
            if let Some(priv_b) = sample.and_then(|s| s.private_bytes) {
                let priv_mb = priv_b as f64 / (1024.0 * 1024.0);
                small_chip(
                    ui,
                    theme,
                    &format!("Private {priv_mb:.0} MB"),
                    theme.chart.memory,
                    true,
                );
            }
            if ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("Mute alerts")
                            .size(type_scale::MICRO)
                            .color(theme.palette.text_secondary),
                    )
                    .fill(theme.pill_track())
                    .stroke(egui::Stroke::NONE)
                    .corner_radius(egui::CornerRadius::same(6)),
                )
                .on_hover_text("Exclude this app from alert notifications")
                .clicked()
            {
                mute_alerts = Some(process_name(&record.image_path).to_string());
            }
            if let Some(end_ms) = record.end_time_ms {
                let exit_clock = format_local_clock(end_ms as f64 / 1000.0, true);
                let text = match record.exit_code {
                    Some(code) => format!("Exited {exit_clock} (code {code})"),
                    None => format!("Exited {exit_clock}"),
                };
                small_chip(ui, theme, &text, theme.palette.text_secondary, false);
            } else {
                small_chip(
                    ui,
                    theme,
                    &format!("Uptime {}", format_uptime(record.start_time_ms)),
                    theme.palette.success,
                    false,
                );
            }
        });
    });

    ui.add_space(6.0);

    // 1b. Per-app Performance / Controls card (Priority, Affinity, EcoQoS -> data\rules.toml)
    render_perf_controls_card(ui, theme, body_w, state, record, protected, auto_rules, background);

    ui.add_space(6.0);

    // 2. Identity & Trust card
    section_card(ui, theme, body_w, "Identity & Trust", |ui, card_w| {
        let auth_text = match (record.signature, clean_publisher(record)) {
            (SignatureStatus::Verified, Some(pub_name)) => format!("Verified — {pub_name}"),
            (SignatureStatus::Verified, None) => "Verified digital signature".to_string(),
            (SignatureStatus::Unsigned, _) => "Unsigned — no digital signature".to_string(),
            (SignatureStatus::Invalid, Some(pub_name)) => {
                format!("Invalid signature ({pub_name})")
            }
            (SignatureStatus::Invalid, None) => "Invalid digital signature".to_string(),
        };
        kv_row(ui, theme, card_w, "Authenticode", &auth_text, false);
        kv_row(
            ui,
            theme,
            card_w,
            "Trust / Integrity",
            integrity_label(record.integrity),
            false,
        );
        kv_row(ui, theme, card_w, "User account", &record.user, false);
        kv_row(
            ui,
            theme,
            card_w,
            "Session",
            &format!("Session {}", record.session_id),
            false,
        );
        let status_text = match (record.end_time_ms, record.exit_code) {
            (Some(end_ms), Some(code)) => format!(
                "Exited {} (code {code})",
                format_local_clock(end_ms as f64 / 1000.0, true)
            ),
            (Some(end_ms), None) => format!(
                "Exited {}",
                format_local_clock(end_ms as f64 / 1000.0, true)
            ),
            (None, _) if record.start_time_ms > 0 => format!(
                "Running (since {})",
                format_local_clock(record.start_time_ms as f64 / 1000.0, true)
            ),
            (None, _) => "Running".to_string(),
        };
        kv_row(ui, theme, card_w, "Status", &status_text, false);
    });

    ui.add_space(6.0);

    // 3. Process tree card
    section_card(ui, theme, body_w, "Process tree", |ui, card_w| {
        let parent_rec = all_processes
            .iter()
            .find(|p| p.pid == record.parent_pid && p.pid != record.pid);
        let child_count = all_processes
            .iter()
            .filter(|p| p.parent_pid == record.pid && p.pid != record.pid)
            .count();

        let label_w = KV_LABEL_MAX_W.min(card_w * 0.40);
        let val_w = (card_w - label_w - KV_COL_GAP).max(40.0);

        ui.allocate_ui_with_layout(
            egui::vec2(card_w, 0.0),
            egui::Layout::left_to_right(egui::Align::Center),
            |ui| {
                ui.set_max_width(card_w);
                ui.spacing_mut().item_spacing.x = KV_COL_GAP;

                ui.allocate_ui_with_layout(
                    egui::vec2(label_w, 0.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_max_width(label_w);
                        ui.label(
                            egui::RichText::new("Parent")
                                .size(type_scale::LABEL)
                                .color(theme.palette.text_secondary),
                        );
                    },
                );

                ui.allocate_ui_with_layout(
                    egui::vec2(val_w, 0.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_max_width(val_w);
                        if let Some(parent) = parent_rec {
                            let p_name = process_name(&parent.image_path);
                            let label = format!("{p_name} ({})", parent.pid);
                            if ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(label)
                                            .size(type_scale::BODY)
                                            .color(theme.palette.accent),
                                    )
                                    .fill(theme.palette.accent.gamma_multiply(0.10))
                                    .stroke(egui::Stroke::new(
                                        1.0,
                                        theme.palette.accent.gamma_multiply(0.32),
                                    ))
                                    .corner_radius(egui::CornerRadius::same(6)),
                                )
                                .on_hover_text("Click to inspect parent process")
                                .clicked()
                            {
                                select_process = Some((parent.pid, parent.start_time_ms));
                            }
                        } else {
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(format!(
                                        "PID {} (not listed)",
                                        record.parent_pid
                                    ))
                                    .monospace()
                                    .size(type_scale::BODY)
                                    .color(theme.palette.text_secondary),
                                )
                                .wrap(),
                            );
                        }
                    },
                );
            },
        );
        ui.add_space(2.0);
        kv_row(
            ui,
            theme,
            card_w,
            "Children",
            &format!("{child_count} in current list"),
            false,
        );
    });

    ui.add_space(6.0);

    // 4. Execution card
    section_card(ui, theme, body_w, "Execution", |ui, card_w| {
        kv_exec_row(ui, theme, card_w, "Program file", &record.image_path, true);
        kv_exec_row(
            ui,
            theme,
            card_w,
            "Launch arguments",
            &record.command_line,
            false,
        );
        kv_exec_row(
            ui,
            theme,
            card_w,
            "Working folder",
            &record.working_directory,
            false,
        );
    });

    ui.add_space(6.0);

    // 5. About card (same PE VS_VERSION_INFO / knowledge.db source as Info tab)
    section_card(ui, theme, body_w, "About", |ui, card_w| {
        let matched = insight.filter(|i| i.path.eq_ignore_ascii_case(&record.image_path));
        if let Some(info) = matched {
            let pe = info.file_version.as_ref();
            let kb = info.knowledge.as_ref();
            let desc = pe
                .map(|v| v.file_description.trim())
                .filter(|s| !s.is_empty())
                .or_else(|| kb.map(|k| k.description.trim()).filter(|s| !s.is_empty()));
            let product = pe.map(|v| v.product_name.trim()).filter(|s| !s.is_empty());
            let version = pe.map(|v| v.file_version.trim()).filter(|s| !s.is_empty());
            let category = kb.map(|k| k.category.trim()).filter(|s| !s.is_empty());

            if desc.is_none() && product.is_none() && version.is_none() && category.is_none() {
                ui.label(
                    egui::RichText::new("No embedded version or reference info available.")
                        .size(type_scale::BODY)
                        .color(theme.palette.text_secondary),
                );
            } else {
                if let Some(d) = desc {
                    kv_row(ui, theme, card_w, "Description", d, false);
                }
                if let Some(p) = product {
                    kv_row(ui, theme, card_w, "Product", p, false);
                }
                if let Some(v) = version {
                    kv_row(ui, theme, card_w, "Version", v, true);
                }
                if let Some(c) = category {
                    kv_row(ui, theme, card_w, "Category", c, false);
                }
            }
        } else if loading_insights {
            ui.label(
                egui::RichText::new("Loading app info…")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
        } else {
            ui.label(
                egui::RichText::new("No embedded version or reference info available.")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
        }
    });

    ui.add_space(6.0);

    // 6. Detected activities card (most recent event per kind for this process)
    section_card(ui, theme, body_w, "Detected activities", |ui, card_w| {
        let recent = recent_events_for_process(events, record);
        if recent.is_empty() {
            ui.label(
                egui::RichText::new("No recent activity recorded.")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
        } else {
            for pin in recent {
                let kind_label = event_kind_label(pin.kind);
                let ts = format_local_clock(pin.timestamp_ms as f64 / 1000.0, false);
                ui.allocate_ui_with_layout(
                    egui::vec2(card_w, 0.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.set_max_width(card_w);
                        ui.spacing_mut().item_spacing.x = 6.0;
                        let (icon_rect, _) =
                            ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
                        crate::icons::paint_event_marker(
                            ui.painter(),
                            icon_rect.center(),
                            7.2,
                            theme,
                            pin.kind,
                        );
                        let priv_state = crate::apps_dir::privacy_state_for_event(events, record, pin.kind);
                        let is_active = priv_state.is_some_and(|s| s.active);
                        let display_text = if is_active {
                            format!("{kind_label} — Active now ({ts})")
                        } else if priv_state.is_some() {
                            format!("{kind_label} — Last used {ts}")
                        } else {
                            format!("{kind_label} — {ts}")
                        };
                        let text_col = if is_active {
                            crate::apps_dir::privacy_icon_color(
                                theme,
                                crate::icons::event_badge(theme, pin.kind).icon,
                                true,
                            )
                        } else {
                            theme.palette.text
                        };
                        let resp = ui.add(
                            egui::Label::new(
                                egui::RichText::new(display_text)
                                    .size(type_scale::BODY)
                                    .color(text_col),
                            )
                            .truncate(),
                        );
                        let hover_tip = if let Some(st) = priv_state {
                            format!(
                                "{}\n{}",
                                crate::apps_dir::format_privacy_tooltip(kind_label, st),
                                pin.detail
                            )
                        } else {
                            pin.detail.clone()
                        };
                        if !hover_tip.trim().is_empty() {
                            resp.on_hover_text(hover_tip);
                        }
                    },
                );
                ui.add_space(2.0);
            }
        }
    });

    ui.add_space(6.0);

    // 7. File Info card (timestamps, first seen, version strings, SHA-256, System Properties)
    let matched_insight = insight.filter(|i| i.path.eq_ignore_ascii_case(&record.image_path));
    let can_open_props = !record.image_path.trim().is_empty();
    let img_path = record.image_path.clone();
    let props_error = &mut state.props_error;
    let existing_props_err = props_error.clone();
    section_card_with_action(
        ui,
        theme,
        body_w,
        "File Info",
        |ui| {
            let btn = egui::Button::new(
                egui::RichText::new("System Properties")
                    .size(type_scale::MICRO)
                    .color(if can_open_props {
                        theme.palette.text_secondary
                    } else {
                        theme.palette.text_secondary.gamma_multiply(0.45)
                    }),
            )
            .fill(theme.pill_track())
            .stroke(egui::Stroke::NONE)
            .corner_radius(egui::CornerRadius::same(5));
            if ui
                .add_enabled(can_open_props, btn)
                .on_hover_text("Open native Windows file Properties dialog")
                .clicked()
            {
                match garud_tray::open_file_properties(&img_path) {
                    Ok(()) => *props_error = None,
                    Err(err) => *props_error = Some(err),
                }
            }
        },
        |ui, card_w| {
            let pe = matched_insight.and_then(|i| i.file_version.as_ref());
            let file_name = process_name(&record.image_path);
            kv_row(ui, theme, card_w, "Name", file_name, true);
            let version = pe
                .map(|v| {
                    if !v.file_version.trim().is_empty() {
                        v.file_version.trim()
                    } else {
                        v.product_version.trim()
                    }
                })
                .filter(|v| !v.is_empty())
                .unwrap_or("—");
            kv_row(ui, theme, card_w, "Version", version, version != "—");
            let created = matched_insight
                .and_then(|i| i.created_ms)
                .map(format_file_timestamp)
                .unwrap_or_else(|| "—".to_string());
            kv_row(ui, theme, card_w, "Created", &created, created != "—");
            let modified = matched_insight
                .and_then(|i| i.modified_ms)
                .map(format_file_timestamp)
                .unwrap_or_else(|| "—".to_string());
            kv_row(ui, theme, card_w, "Modified", &modified, modified != "—");
            let first_seen = matched_insight
                .and_then(|i| i.first_seen_ms)
                .map(format_file_timestamp)
                .unwrap_or_else(|| "—".to_string());
            kv_row(ui, theme, card_w, "First seen", &first_seen, first_seen != "—");
            if let Some(orig) = pe
                .map(|v| v.original_filename.trim())
                .filter(|s| !s.is_empty())
            {
                kv_row(ui, theme, card_w, "Original name", orig, true);
            }
            if let Some(copy) = pe
                .map(|v| v.legal_copyright.trim())
                .filter(|s| !s.is_empty())
            {
                kv_row(ui, theme, card_w, "Copyright", copy, false);
            }

            // SHA-256 row (truncated mono + one-click Copy button + full digest tooltip)
            let sha_opt = matched_insight.and_then(|i| i.sha256.as_deref());
            let label_w = KV_LABEL_MAX_W.min(card_w * 0.40);
            let val_w = (card_w - label_w - KV_COL_GAP).max(40.0);
            ui.allocate_ui_with_layout(
                egui::vec2(card_w, 0.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.set_max_width(card_w);
                    ui.spacing_mut().item_spacing.x = KV_COL_GAP;
                    ui.allocate_ui_with_layout(
                        egui::vec2(label_w, 0.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_max_width(label_w);
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new("SHA-256")
                                        .size(type_scale::LABEL)
                                        .color(theme.palette.text_secondary),
                                )
                                .truncate(),
                            );
                        },
                    );
                    ui.allocate_ui_with_layout(
                        egui::vec2(val_w, 0.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| {
                            ui.set_max_width(val_w);
                            ui.spacing_mut().item_spacing.x = 6.0;
                            if let Some(sha) = sha_opt {
                                let short = truncate_sha256(sha);
                                ui.label(
                                    egui::RichText::new(short)
                                        .monospace()
                                        .size(type_scale::BODY)
                                        .color(theme.palette.text),
                                )
                                .on_hover_text(sha);
                                if ui
                                    .add(
                                        egui::Button::new(
                                            egui::RichText::new("Copy")
                                                .size(type_scale::MICRO)
                                                .color(theme.palette.text_secondary),
                                        )
                                        .fill(theme.pill_track())
                                        .stroke(egui::Stroke::NONE)
                                        .corner_radius(egui::CornerRadius::same(5)),
                                    )
                                    .on_hover_text("Copy full SHA-256 digest")
                                    .clicked()
                                {
                                    ui.ctx().copy_text(sha.to_string());
                                }
                            } else {
                                let placeholder = if loading_insights {
                                    "Computing…"
                                } else {
                                    "—"
                                };
                                ui.label(
                                    egui::RichText::new(placeholder)
                                        .size(type_scale::BODY)
                                        .color(theme.palette.text_secondary),
                                );
                            }
                        },
                    );
                },
            );

            if let Some(err) = existing_props_err.as_deref() {
                ui.add_space(4.0);
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(err)
                            .size(type_scale::LABEL)
                            .color(theme.palette.danger),
                    )
                    .wrap(),
                );
            }
        },
    );

    (select_process, open_firewall, mute_alerts)
}

fn auto_priority_label(p: Option<AutoPriority>) -> &'static str {
    match p {
        None => "Default",
        Some(AutoPriority::Idle) => "Idle",
        Some(AutoPriority::BelowNormal) => "Below Normal",
        Some(AutoPriority::Normal) => "Normal",
        Some(AutoPriority::AboveNormal) => "Above Normal",
        Some(AutoPriority::High) => "High",
    }
}

fn parse_affinity_hex(raw: &str) -> Result<Option<u64>, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mask = u64::from_str_radix(hex, 16).map_err(|_| "Affinity must be hex (e.g. 0xF)")?;
    if mask == 0 {
        return Err("Affinity mask cannot be 0");
    }
    Ok(Some(mask))
}

#[allow(clippy::too_many_arguments)]
fn render_perf_controls_card(
    ui: &mut egui::Ui,
    theme: &Theme,
    body_w: f32,
    state: &mut InspectorState,
    record: &ProcessRecord,
    protected: bool,
    auto_rules: &[AutoRule],
    background: &Background,
) {
    let name = process_name(&record.image_path);
    let rule_id = format!(
        "ui_perf_{}",
        name.to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
    );
    let existing = auto_rules
        .iter()
        .find(|r| r.id == rule_id || r.exe.eq_ignore_ascii_case(name));

    section_card(ui, theme, body_w, "Performance / Controls", |ui, card_w| {
        if protected {
            ui.label(
                egui::RichText::new("Protected Windows process — performance rules disabled.")
                    .size(type_scale::LABEL)
                    .color(theme.palette.text_secondary),
            );
            return;
        }
        ui.horizontal(|ui| {
            ui.label(
                egui::RichText::new("CPU Priority")
                    .size(type_scale::LABEL)
                    .color(theme.palette.text_secondary),
            );
            if let Some(Some(picked)) = motion::origin_menu(
                ui,
                theme,
                ("perf_priority", record.pid),
                auto_priority_label(state.perf_priority),
                |ui| {
                    let mut chosen = None;
                    for opt in [
                        None,
                        Some(AutoPriority::Idle),
                        Some(AutoPriority::BelowNormal),
                        Some(AutoPriority::Normal),
                        Some(AutoPriority::AboveNormal),
                        Some(AutoPriority::High),
                    ] {
                        if ui
                            .selectable_label(state.perf_priority == opt, auto_priority_label(opt))
                            .clicked()
                        {
                            chosen = Some(opt);
                            ui.close();
                        }
                    }
                    chosen
                },
            ) {
                state.perf_priority = picked;
            }
            ui.checkbox(&mut state.perf_ecoqos, "Power saver");
        });
        ui.add_space(3.0);
        let cores = std::thread::available_parallelism()
            .map(|n| n.get().min(64))
            .unwrap_or(4);
        let all_mask = if cores >= 64 { u64::MAX } else { (1u64 << cores) - 1 };
        let half = (cores / 2).max(1);
        let first_half = (1u64 << half) - 1;
        let second_half = all_mask ^ first_half;

        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = egui::vec2(4.0, 3.0);
            ui.label(
                egui::RichText::new("Affinity")
                    .size(type_scale::LABEL)
                    .color(theme.palette.text_secondary),
            );
            ui.add(
                egui::TextEdit::singleline(&mut state.perf_affinity_hex)
                    .hint_text("All cores")
                    .desired_width((card_w * 0.28).clamp(64.0, 100.0)),
            );
            if ui.small_button("All").clicked() {
                state.perf_affinity_hex.clear();
            }
            if ui.small_button("1st ½").clicked() {
                state.perf_affinity_hex = format!("0x{first_half:X}");
            }
            if second_half != 0 && ui.small_button("2nd ½").clicked() {
                state.perf_affinity_hex = format!("0x{second_half:X}");
            }
        });

        if let Some(err) = state.perf_error.as_deref() {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(err)
                        .size(type_scale::LABEL)
                        .color(theme.palette.danger),
                )
                .wrap(),
            );
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Apply").clicked() {
                match parse_affinity_hex(&state.perf_affinity_hex) {
                    Ok(affinity) => {
                        let rule = AutoRule {
                            id: existing.map(|r| r.id.clone()).unwrap_or_else(|| rule_id.clone()),
                            exe: name.to_string(),
                            path: (!record.image_path.trim().is_empty())
                                .then(|| record.image_path.clone()),
                            publisher: None,
                            triggers: Vec::new(),
                            priority: state.perf_priority,
                            affinity,
                            ecoqos: state.perf_ecoqos,
                            disable_detection: existing.is_some_and(|r| r.disable_detection),
                            enabled: true,
                        };
                        if !rule.has_effect() {
                            if let Some(old) = existing {
                                state.perf_error = None;
                                background.send(UiCommand::DeleteAutoRule {
                                    id: old.id.clone(),
                                });
                            } else {
                                state.perf_error =
                                    Some("Pick a priority, CPU core mask, or Power saver.".to_string());
                            }
                        } else {
                            state.perf_error = None;
                            background.send(UiCommand::SetAutoRule(Box::new(rule)));
                        }
                    }
                    Err(msg) => state.perf_error = Some(msg.to_string()),
                }
            }
            if let Some(old) = existing {
                if ui.button("Clear Rule").clicked() {
                    state.perf_priority = None;
                    state.perf_ecoqos = false;
                    state.perf_affinity_hex.clear();
                    state.perf_error = None;
                    background.send(UiCommand::DeleteAutoRule { id: old.id.clone() });
                }
            }
        });
    });
}

/// Formats a Unix millisecond timestamp as `YYYY-MM-DD HH:MM UTC`.
fn format_file_timestamp(unix_ms: i64) -> String {
    if unix_ms <= 0 {
        return "—".to_string();
    }
    let total_secs = unix_ms / 1000;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    // Howard Hinnant's civil-from-days algorithm (Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    if m <= 2 {
        y += 1;
    }
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02} UTC")
}

/// Truncates a 64-char SHA-256 hex digest for compact display (`10…8`).
fn truncate_sha256(hex: &str) -> String {
    if hex.len() <= 20 {
        hex.to_string()
    } else {
        format!("{}…{}", &hex[..10], &hex[hex.len() - 8..])
    }
}

fn event_kind_label(kind: EventKind) -> &'static str {
    match kind {
        EventKind::WebcamAccess => "Camera Access",
        EventKind::MicrophoneAccess => "Microphone Access",
        EventKind::LocationAccess => "Location Access",
        EventKind::UnsignedLaunch => "Unknown App Launch",
        EventKind::FirewallBlock => "Firewall Block",
        EventKind::HostsFileEdit => "Hosts File Edit",
        EventKind::StartupEntryEdit => "Startup Entry Edit",
        EventKind::BrowserExtensionChange => "Browser Extension Change",
        EventKind::ResourceSpike => "Resource Spike",
        EventKind::AppLaunchSummary => "App Launch",
        EventKind::ManualPin => "Manual Pin",
        EventKind::NewConnection => "New Connection",
        EventKind::CriticalTemp => "Critical Temp",
        EventKind::AppUpdated => "App Updated",
        EventKind::NewAppLaunched => "New App Launched",
        EventKind::DriverServiceChange => "Driver / Service Changed",
    }
}

fn event_matches_process(pin: &EventPin, record: &ProcessRecord) -> bool {
    let subj = pin.subject.trim();
    if subj.is_empty() {
        return false;
    }
    if subj.eq_ignore_ascii_case(&record.image_path) {
        return true;
    }
    let exe_name = process_name(&record.image_path);
    if exe_name.is_empty() {
        return false;
    }
    let subj_name = process_name(subj);
    subj.eq_ignore_ascii_case(exe_name) || subj_name.eq_ignore_ascii_case(exe_name)
}

/// Returns the most recent event per `EventKind` matching `record`, newest first.
fn recent_events_for_process<'a>(events: &'a [EventPin], record: &ProcessRecord) -> Vec<&'a EventPin> {
    let mut matching: Vec<&'a EventPin> = events
        .iter()
        .filter(|pin| event_matches_process(pin, record))
        .collect();
    matching.sort_by(|a, b| b.timestamp_ms.cmp(&a.timestamp_ms));
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for pin in matching {
        let key = std::mem::discriminant(&pin.kind);
        if seen.insert(key) {
            out.push(pin);
        }
    }
    out
}

fn render_sockets_tab(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    body_w: f32,
    pid: u32,
    sockets: &[SocketRecord],
    background: &Background,
) {
    if motion::action_progress_button(ui, theme, "Refresh Sockets", &mut state.sockets_btn) {
        state.loading_sockets = true;
        state.sockets_btn.trigger();
        background.send(UiCommand::FetchSockets);
    }
    ui.add_space(6.0);

    if state.loading_sockets {
        motion::skeleton_lines(ui, theme, 4);
        return;
    }

    let mine: Vec<&SocketRecord> = sockets.iter().filter(|s| s.pid == pid).collect();
    if mine.is_empty() {
        ui.add(
            egui::Label::new(
                egui::RichText::new("No active network connections for this app.")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            )
            .wrap(),
        );
        return;
    }

    section_card(ui, theme, body_w, "Active connections", |ui, _card_w| {
        for sock in mine {
            let proto = match sock.protocol {
                SocketProtocol::Tcp => "TCP",
                SocketProtocol::Udp => "UDP",
            };
            let remote = match &sock.domain {
                Some(domain) => format!("{domain} ({}:{})", sock.remote.address, sock.remote.port),
                None => format!("{}:{}", sock.remote.address, sock.remote.port),
            };
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!(
                        "{proto} {}:{} -> {remote} [{}]",
                        sock.local.address, sock.local.port, sock.state
                    ))
                    .monospace()
                    .size(type_scale::BODY)
                    .color(theme.palette.text),
                )
                .wrap(),
            );
            ui.add_space(2.0);
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn render_firewall_tab(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    body_w: f32,
    record: &ProcessRecord,
    rules: &RuleSet,
    protected: bool,
    background: &Background,
) {
    if protected {
        ui.add(
            egui::Label::new(
                egui::RichText::new("Protected Windows processes always keep network access.")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            )
            .wrap(),
        );
        return;
    }

    section_card(ui, theme, body_w, "Per-app firewall rule", |ui, card_w| {
        motion::squash_toggle(ui, theme, "fw_rule_enabled", &mut state.fw_enabled, "Rule active");
        if let Some(pub_name) = clean_publisher(record) {
            ui.add_space(4.0);
            ui.checkbox(
                &mut state.fw_match_publisher,
                format!("Block all verified apps by {pub_name}"),
            )
            .on_hover_text(
                "Applies this network rule across every verified app signed by this publisher (distinct from Block launch in Actions).",
            );
        } else {
            state.fw_match_publisher = false;
        }
        ui.add_space(6.0);

        ui.label(
            egui::RichText::new("Network Access Mode")
                .size(type_scale::LABEL)
                .color(theme.palette.text_secondary),
        );
        if let Some(Some(picked)) = motion::origin_menu(
            ui,
            theme,
            ("inspector_fw_mode", record.pid),
            firewall_mode_label(state.fw_mode),
            |ui| {
                let mut chosen = None;
                for candidate in [
                    FirewallMode::AllowAll,
                    FirewallMode::BlockInternet,
                    FirewallMode::LanOnly,
                    FirewallMode::BlockRemoteEndpoint,
                ] {
                    if ui
                        .selectable_label(
                            state.fw_mode == candidate,
                            firewall_mode_label(candidate),
                        )
                        .clicked()
                    {
                        chosen = Some(candidate);
                        ui.close();
                    }
                }
                chosen
            },
        ) {
            state.fw_mode = picked;
        }

        ui.add_space(8.0);
        ui.label(
            egui::RichText::new("Specific Blocked Targets (IP / Port)")
                .size(type_scale::LABEL)
                .color(theme.palette.text_secondary),
        );

        let kind_labels = ["IP", "Port"];
        ui.horizontal_wrapped(|ui| {
            if let Some(Some(k)) = motion::origin_menu(
                ui,
                theme,
                ("fw_target_kind", record.pid),
                kind_labels[state.fw_target_kind % 2],
                |ui| {
                    let mut picked = None;
                    for (idx, lbl) in kind_labels.iter().enumerate() {
                        if ui
                            .selectable_label(state.fw_target_kind == idx, *lbl)
                            .clicked()
                        {
                            picked = Some(idx);
                            ui.close();
                        }
                    }
                    picked
                },
            ) {
                state.fw_target_kind = k;
            }
            let edit_w = (card_w - 115.0).clamp(70.0, 180.0);
            ui.add(egui::TextEdit::singleline(&mut state.fw_target_input).desired_width(edit_w));
            if ui.button("Add").clicked() {
                let trimmed = state.fw_target_input.trim();
                if !trimmed.is_empty() {
                    match state.fw_target_kind % 2 {
                        0 => state.fw_targets.push(RuleTarget::Ip(trimmed.to_string())),
                        _ => match trimmed.parse::<u16>() {
                            Ok(port) => state.fw_targets.push(RuleTarget::Port(port)),
                            Err(_) => {
                                state.fw_validation_error =
                                    Some("Port must be 1..=65535".to_string());
                            }
                        },
                    }
                    state.fw_target_input.clear();
                }
            }
        });

        let mut remove_idx: Option<usize> = None;
        for (idx, target) in state.fw_targets.iter().enumerate() {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    egui::RichText::new(target.label())
                        .monospace()
                        .size(type_scale::BODY)
                        .color(theme.palette.text),
                );
                if ui.small_button("Remove").clicked() {
                    remove_idx = Some(idx);
                }
            });
        }
        if let Some(idx) = remove_idx {
            state.fw_targets.remove(idx);
        }

        if let Some(err) = &state.fw_validation_error {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(err)
                        .size(type_scale::LABEL)
                        .color(theme.palette.danger),
                )
                .wrap(),
            );
        }

        ui.add_space(8.0);
        let existing = matching_rule(rules, &record.image_path);
        ui.horizontal_wrapped(|ui| {
            if motion::action_progress_button(ui, theme, "Apply Rule", &mut state.rule_btn) {
                if state.fw_mode == FirewallMode::AllowAll && state.fw_targets.is_empty() {
                    if let Some(rule) = existing {
                        state.rule_btn.trigger();
                        background.send(UiCommand::DeleteAppRule {
                            id: rule.id.clone(),
                        });
                    }
                    state.fw_validation_error = None;
                } else {
                    let candidate = AppRule {
                        id: existing
                            .map(|r| r.id.clone())
                            .unwrap_or_else(|| rule_id_for_path(&record.image_path)),
                        app_path: record.image_path.clone(),
                        publisher: record.publisher.clone(),
                        mode: state.fw_mode,
                        blocked: state.fw_targets.clone(),
                        enabled: state.fw_enabled,
                        match_publisher: state.fw_match_publisher
                            && clean_publisher(record).is_some(),
                    };
                    match candidate.validate() {
                        Ok(()) => {
                            state.fw_validation_error = None;
                            state.rule_btn.trigger();
                            background.send(UiCommand::SetAppRule(Box::new(candidate)));
                        }
                        Err(err) => state.fw_validation_error = Some(err.to_string()),
                    }
                }
            }
            if let Some(rule) = existing {
                if ui.button("Remove Rule").clicked() {
                    state.rule_btn.trigger();
                    background.send(UiCommand::DeleteAppRule {
                        id: rule.id.clone(),
                    });
                    state.fw_mode = FirewallMode::AllowAll;
                    state.fw_targets.clear();
                }
            }
        });
    });
}

fn render_insights_tab(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    body_w: f32,
    record: &ProcessRecord,
    insight: Option<&AppInsight>,
    background: &Background,
) {
    if motion::action_progress_button(ui, theme, "Refresh App Info", &mut state.insights_btn) {
        state.loading_insights = true;
        state.insights_btn.trigger();
        background.send(UiCommand::FetchAppInsights {
            path: record.image_path.clone(),
        });
    }
    ui.add_space(6.0);

    if state.loading_insights {
        motion::skeleton_lines(ui, theme, 4);
        return;
    }

    let Some(info) = insight.filter(|i| i.path.eq_ignore_ascii_case(&record.image_path)) else {
        ui.add(
            egui::Label::new(
                egui::RichText::new("Click Refresh App Info to read file metadata and reference info.")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            )
            .wrap(),
        );
        return;
    };

    section_card(ui, theme, body_w, "File Version Info", |ui, card_w| {
        if let Some(pe) = &info.file_version {
            kv_row(ui, theme, card_w, "Product", &pe.product_name, false);
            kv_row(ui, theme, card_w, "Company", &pe.company_name, false);
            kv_row(
                ui,
                theme,
                card_w,
                "Description",
                &pe.file_description,
                false,
            );
            kv_row(ui, theme, card_w, "Version", &pe.file_version, true);
        } else {
            ui.label(
                egui::RichText::new("—")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
        }
    });

    ui.add_space(6.0);
    section_card(ui, theme, body_w, "App Knowledge Base", |ui, card_w| {
        if let Some(kb) = &info.knowledge {
            kv_row(ui, theme, card_w, "Binary", &kb.binary_name, true);
            kv_row(ui, theme, card_w, "Category", &kb.category, false);
            kv_row(ui, theme, card_w, "Description", &kb.description, false);
        } else {
            ui.label(
                egui::RichText::new("No reference entry")
                    .size(type_scale::BODY)
                    .color(theme.palette.text_secondary),
            );
        }
    });
}

fn render_file_locks_tab(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut InspectorState,
    body_w: f32,
    file_locks: Option<&(String, Vec<FileLockInfo>)>,
    background: &Background,
) {
    section_card(ui, theme, body_w, "File lock lookup", |ui, card_w| {
        ui.horizontal_wrapped(|ui| {
            let edit_w = (card_w - 125.0).clamp(80.0, 260.0);
            ui.add(egui::TextEdit::singleline(&mut state.lock_path_input).desired_width(edit_w));
            if motion::action_progress_button(ui, theme, "Find File Locks", &mut state.locks_btn)
                && !state.lock_path_input.trim().is_empty()
            {
                state.loading_locks = true;
                state.locks_btn.trigger();
                background.send(UiCommand::FindFileLocks {
                    path: state.lock_path_input.trim().to_string(),
                });
            }
        });
        ui.add_space(6.0);

        if state.loading_locks {
            motion::skeleton_lines(ui, theme, 3);
            return;
        }

        if let Some((path, locks)) = file_locks {
            ui.add(
                egui::Label::new(
                    egui::RichText::new(format!("{} handle(s) holding {path}", locks.len()))
                        .size(type_scale::LABEL)
                        .color(theme.palette.text_secondary),
                )
                .wrap(),
            );
            for lock in locks {
                ui.add(
                    egui::Label::new(
                        egui::RichText::new(format!(
                            "PID {} {} [{}] 0x{:x} — {}",
                            lock.pid, lock.name, lock.kind, lock.handle_value, lock.path
                        ))
                        .monospace()
                        .size(type_scale::BODY)
                        .color(theme.palette.text),
                    )
                    .wrap(),
                );
            }
            if !locks.is_empty() {
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if motion::hold_to_confirm_button(
                        ui,
                        theme,
                        ("close_handles", path.as_str()),
                        "Close Handles",
                        "Closing…",
                    ) {
                        background.send(UiCommand::UnlockFile {
                            path: path.clone(),
                            confirm: true,
                            kill: false,
                        });
                    }
                    if motion::hold_to_confirm_button(
                        ui,
                        theme,
                        ("kill_holders", path.as_str()),
                        "Kill Holders",
                        "Killing…",
                    ) {
                        background.send(UiCommand::UnlockFile {
                            path: path.clone(),
                            confirm: true,
                            kill: true,
                        });
                    }
                });
            }
        }
    });
}

fn integrity_label(level: IntegrityLevel) -> &'static str {
    match level {
        IntegrityLevel::Untrusted => "Untrusted",
        IntegrityLevel::Low => "Low",
        IntegrityLevel::Medium => "Medium",
        IntegrityLevel::High => "High",
        IntegrityLevel::System => "System",
    }
}

fn format_uptime(start_ms: i64) -> String {
    if start_ms <= 0 {
        return "—".to_string();
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let secs = now_ms.saturating_sub(start_ms).max(0) / 1000;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 86_400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86_400, (secs % 86_400) / 3600)
    }
}

fn format_disk_rate(bps: u64) -> String {
    let mb = bps as f64 / 1_000_000.0;
    if mb >= 10.0 {
        format!("{mb:.0} MB/s")
    } else if mb >= 0.05 {
        format!("{mb:.1} MB/s")
    } else {
        "0 MB/s".to_string()
    }
}

fn format_net_rate_units(bps: u64) -> String {
    let mb = bps as f64 / 1_000_000.0;
    if mb >= 10.0 {
        format!("{mb:.0} MB/s")
    } else if mb >= 1.0 {
        format!("{mb:.1} MB/s")
    } else if bps >= 1000 {
        format!("{:.0} KB/s", bps as f64 / 1000.0)
    } else {
        format!("{bps} B/s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_net_rate_uses_consistent_byte_units() {
        assert_eq!(format_net_rate_units(0), "0 B/s");
        assert_eq!(format_net_rate_units(512), "512 B/s");
        assert_eq!(format_net_rate_units(12_400), "12 KB/s");
        assert_eq!(format_net_rate_units(2_400_000), "2.4 MB/s");
        assert_eq!(format_net_rate_units(15_600_000), "16 MB/s");
    }

    #[test]
    fn file_info_formatting_handles_timestamps_and_sha256() {
        assert_eq!(format_file_timestamp(0), "—");
        // 2024-03-15 14:30:00 UTC
        assert_eq!(
            format_file_timestamp(1_710_513_000_000),
            "2024-03-15 14:30 UTC"
        );
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(truncate_sha256(digest), "ba7816bf8f…f20015ad");
        assert_eq!(truncate_sha256("abcd"), "abcd");
    }

    #[test]
    fn recent_events_filters_and_dedupes_by_kind_newest_first() {
        let rec = ProcessRecord {
            pid: 4242,
            parent_pid: 100,
            image_path: r"C:\Apps\cam\demo.exe".to_string(),
            command_line: String::new(),
            working_directory: String::new(),
            user: String::new(),
            session_id: 1,
            integrity: IntegrityLevel::Medium,
            signature: SignatureStatus::Unsigned,
            publisher: None,
            start_time_ms: 1000,
            end_time_ms: None,
            exit_code: None,
        };
        let events = vec![
            EventPin {
                timestamp_ms: 1000,
                kind: EventKind::WebcamAccess,
                subject: r"C:\Apps\cam\demo.exe".to_string(),
                detail: "older".to_string(),
            },
            EventPin {
                timestamp_ms: 3000,
                kind: EventKind::WebcamAccess,
                subject: "DEMO.EXE".to_string(),
                detail: "newer".to_string(),
            },
            EventPin {
                timestamp_ms: 2000,
                kind: EventKind::MicrophoneAccess,
                subject: r"C:\Apps\cam\demo.exe".to_string(),
                detail: "mic".to_string(),
            },
            EventPin {
                timestamp_ms: 4000,
                kind: EventKind::FirewallBlock,
                subject: r"C:\Other\other.exe".to_string(),
                detail: "unrelated".to_string(),
            },
        ];
        let out = recent_events_for_process(&events, &rec);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].kind, EventKind::WebcamAccess);
        assert_eq!(out[0].detail, "newer");
        assert_eq!(out[1].kind, EventKind::MicrophoneAccess);
    }

    #[test]
    fn active_gpu_tiles_hides_idle_and_colors_distinctly() {
        let theme = Theme::from_index(0);
        let sample = ProcessSample {
            pid: 42,
            parent_pid: 1,
            name: "app.exe".into(),
            cpu_percent: 0.0,
            ram_bytes: 0,
            disk_read_bytes_per_sec: 0,
            disk_write_bytes_per_sec: 0,
            net_down_bytes_per_sec: Some(0),
            net_up_bytes_per_sec: Some(0),
            private_bytes: None,
            is_suspended: false,
            gpu_percent: 0.0,
            est_power_mw: None,
        };
        let mut frame = TelemetryFrame::default();
        frame.peaks.gpu_adapters = vec![
            vec![core_ipc::PeakTask { pid: 42, start_time_ms: 0, name: "app.exe".into(), value: 12.5 }],
            vec![core_ipc::PeakTask { pid: 99, start_time_ms: 0, name: "other.exe".into(), value: 30.0 }],
        ];
        // PID 42 uses only GPU 0 -> 1 tile (teal).
        let t1 = active_gpu_tiles(&theme, &sample, Some(&frame), 42);
        assert_eq!(t1.len(), 1);
        assert_eq!(t1[0].0, "GPU 0");
        assert_eq!(t1[0].3, theme.chart.gpu0);

        // PID 777 uses neither -> 0 tiles.
        assert!(active_gpu_tiles(&theme, &sample, Some(&frame), 777).is_empty());

        // Add GPU 1 usage for PID 42 -> 2 tiles (teal + rose).
        frame.peaks.gpu_adapters[1].push(core_ipc::PeakTask {
            pid: 42,
            start_time_ms: 0,
            name: "app.exe".into(),
            value: 6.2,
        });
        let t2 = active_gpu_tiles(&theme, &sample, Some(&frame), 42);
        assert_eq!(t2.len(), 2);
        assert_eq!(t2[0].0, "GPU 0");
        assert_eq!(t2[1].0, "GPU 1");
        assert_eq!(t2[1].3, theme.chart.gpu1);
    }

    #[test]
    fn width_bounds_clamp_cleanly_and_never_drift() {
        // Wide 1920 px window: 400 default, 340 min, 520 max (46% = 883 > 520).
        assert_eq!(inspector_width_bounds(1920.0), (340.0, 400.0, 520.0));

        // 1280 px window: 400 default, 340 min, 520 max (46% = 588.8 > 520).
        let (min_w, def_w, max_w) = inspector_width_bounds(1280.0);
        assert_eq!((min_w, def_w, max_w), (340.0, 400.0, 520.0));
        assert!(1280.0 - max_w >= 500.0);

        // 1024 px window: max caps at 46% (~471.04 px), keeping main pane >= 552 px.
        let (min_w, def_w, max_w) = inspector_width_bounds(1024.0);
        assert!(min_w <= def_w && def_w <= max_w);
        assert!((max_w - 1024.0 * 0.46).abs() < 0.01);
        assert!(1024.0 - max_w >= 500.0);

        // Narrow 520 px snapped window: bounded strictly inside viewport.
        let (min_w, def_w, max_w) = inspector_width_bounds(520.0);
        assert!(min_w >= 240.0);
        assert!(min_w <= def_w && def_w <= max_w);
        assert!(max_w < 520.0);

        // Repeated calls are strictly idempotent (zero frame-to-frame drift).
        for w in [520.0, 800.0, 980.0, 1024.0, 1280.0, 1920.0] {
            assert_eq!(inspector_width_bounds(w), inspector_width_bounds(w));
        }
    }
}
