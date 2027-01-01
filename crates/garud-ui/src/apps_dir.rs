//! Calm, static Apps & rules directory rendered solely inside `ShellTab::Apps`.
//!
//! Combines running processes, valid previously seen `.exe` records, and apps
//! with saved rules (IFEO disabled, WFP network blocks, and performance
//! auto-rules) in stable alphabetical order — completely separate from
//! Monitor's live telemetry table.

use std::collections::{HashMap, HashSet};

use core_ipc::{
    is_protected_process, rule_matches, AppRule, AutoPriority, AutoRule, EventKind, EventPin,
    FirewallMode, ProcessRecord, ProcessSample, RuleSet, SignatureStatus,
};

use crate::charts::resolve_event;
use crate::icons::{paint_icon, Icon};
use crate::pipe_client::{Background, UiCommand};
use crate::process_table::{
    clamp_menu_anchor, clean_publisher_label, matching_rule, menu_item_btn, paint_app_badge_sized,
    process_name, rule_id_for_path, ProcessKey, TableEvent,
};
use crate::theme::{type_scale, Theme};

const UNSIGNED_GROUP: &str = "Unsigned";

/// Directory grouping mode for `ShellTab::Apps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsGrouping {
    #[default]
    Publisher,
    Flat,
}

/// Lifecycle filter for `ShellTab::Apps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsRunFilter {
    #[default]
    All,
    Running,
    Exited,
}

impl AppsRunFilter {
    pub fn label(self) -> &'static str {
        match self {
            AppsRunFilter::All => "All",
            AppsRunFilter::Running => "Running",
            AppsRunFilter::Exited => "Exited",
        }
    }
}

/// Activity icon filter for `ShellTab::Apps`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AppsActivityFilter {
    #[default]
    All,
    Camera,
    Mic,
    Location,
    Network,
    Unsigned,
}

impl AppsActivityFilter {
    pub const ITEMS: [AppsActivityFilter; 6] = [
        AppsActivityFilter::All,
        AppsActivityFilter::Camera,
        AppsActivityFilter::Mic,
        AppsActivityFilter::Location,
        AppsActivityFilter::Network,
        AppsActivityFilter::Unsigned,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AppsActivityFilter::All => "All activities",
            AppsActivityFilter::Camera => "Camera",
            AppsActivityFilter::Mic => "Mic",
            AppsActivityFilter::Location => "Location",
            AppsActivityFilter::Network => "Network",
            AppsActivityFilter::Unsigned => "Unsigned",
        }
    }
}

/// Tracks active vs past privacy access and last-observed timestamp for one category.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrivacyAccess {
    pub seen: bool,
    pub active: bool,
    pub last_ms: i64,
}

impl PrivacyAccess {
    /// Records one event (`started = true` when detail says `"started using"` or
    /// doesn't explicitly say `"stopped using"`).
    pub fn record(&mut self, ts_ms: i64, started: bool) {
        if !self.seen || ts_ms >= self.last_ms {
            self.seen = true;
            self.last_ms = ts_ms;
            self.active = started;
        }
    }
}

/// Subtle activity flags plus active/past privacy access state inferred from recorded events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppActivities {
    pub camera: bool,
    pub mic: bool,
    pub location: bool,
    pub camera_state: PrivacyAccess,
    pub mic_state: PrivacyAccess,
    pub location_state: PrivacyAccess,
    pub network: bool,
    pub unsigned: bool,
}

impl AppActivities {
    pub fn has_any_privacy(self) -> bool {
        self.camera || self.mic || self.location
    }
}

pub(crate) fn is_privacy_start_event(pin: &EventPin) -> bool {
    !pin.detail.to_ascii_lowercase().contains("stopped using")
}

/// Formats a human-readable tooltip describing active vs past privacy access.
pub(crate) fn format_privacy_tooltip(label: &str, state: PrivacyAccess) -> String {
    if state.last_ms <= 0 {
        return if state.active {
            format!("{label}: Active now")
        } else {
            format!("{label} accessed")
        };
    }
    let clock = crate::lanes::format_local_clock(state.last_ms as f64 / 1000.0, true);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(state.last_ms);
    let ago_s = (now_ms - state.last_ms).max(0) / 1000;
    let ago = if ago_s < 60 {
        format!("{ago_s}s ago")
    } else if ago_s < 3600 {
        format!("{}m ago", ago_s / 60)
    } else if ago_s < 86_400 {
        format!("{}h ago", ago_s / 3600)
    } else {
        format!("{}d ago", ago_s / 86_400)
    };
    if state.active {
        format!("{label}: Active now (started {clock} · {ago})")
    } else {
        format!("{label}: Last used {clock} ({ago})")
    }
}

/// Shared privacy icon triplet helper (`Location`, `Mic`, `Camera`) used by
/// `Apps` and `Running Apps` so active vs past status looks identical everywhere.
pub(crate) fn privacy_icon_color(theme: &Theme, icon: Icon, active: bool) -> egui::Color32 {
    if active {
        match icon {
            Icon::Camera => theme.subsystem.gpu,
            Icon::Mic => theme.subsystem.temp,
            Icon::Location => theme.palette.accent,
            _ => theme.palette.accent,
        }
    } else {
        theme.palette.text_secondary.gamma_multiply(0.84)
    }
}

/// Builds a map of lowercase exe basename -> privacy/activity status from `events`.
pub(crate) fn build_privacy_map(events: &[EventPin], processes: &[ProcessRecord]) -> HashMap<String, AppActivities> {
    build_activity_map(events, processes)
}

/// Infers live/past privacy state for one `ProcessRecord` directly from `events`.
pub(crate) fn privacy_state_for_event(events: &[EventPin], record: &ProcessRecord, kind: EventKind) -> Option<PrivacyAccess> {
    if !matches!(
        kind,
        EventKind::WebcamAccess | EventKind::MicrophoneAccess | EventKind::LocationAccess
    ) {
        return None;
    }
    let exe_name = process_name(&record.image_path);
    let mut state = PrivacyAccess::default();
    for pin in events {
        if pin.kind != kind {
            continue;
        }
        let subj = pin.subject.trim();
        let matched = subj.eq_ignore_ascii_case(&record.image_path)
            || (!exe_name.is_empty()
                && (subj.eq_ignore_ascii_case(exe_name)
                    || process_name(subj).eq_ignore_ascii_case(exe_name)));
        if matched {
            state.record(pin.timestamp_ms, is_privacy_start_event(pin));
        }
    }
    state.seen.then_some(state)
}

impl AppActivities {
    pub fn matches(self, filter: AppsActivityFilter) -> bool {
        match filter {
            AppsActivityFilter::All => true,
            AppsActivityFilter::Camera => self.camera,
            AppsActivityFilter::Mic => self.mic,
            AppsActivityFilter::Location => self.location,
            AppsActivityFilter::Network => self.network,
            AppsActivityFilter::Unsigned => self.unsigned,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppDangerAction {
    EndTask,
    EndTree,
    DisableApp,
}

/// Persistent UI state for the calm Apps directory.
#[derive(Default)]
pub struct AppsDirState {
    pub grouping: AppsGrouping,
    pub run_filter: AppsRunFilter,
    pub activity_filter: AppsActivityFilter,
    pub disabled_only: bool,
    pub collapsed_publishers: HashSet<String>,
    pub pending_expand_all: Option<bool>,
    /// Friendly display names learned from `AppInsight` (lowercased path -> label).
    pub friendly_names: HashMap<String, String>,
    open_app_menu: Option<(String, egui::Pos2)>,
    open_pub_menu: Option<(String, egui::Pos2)>,
    armed_app_action: Option<(String, AppDangerAction)>,
    armed_pub_action: Option<String>,
}

/// One stable directory entry representing an executable app.
#[derive(Debug, Clone)]
pub struct AppDirEntry {
    pub id: String,
    pub display_name: String,
    pub exe_name: String,
    pub image_path: String,
    pub publisher_label: String,
    pub is_unsigned: bool,
    pub protected: bool,
    pub running_count: usize,
    pub is_running: bool,
    pub is_exited: bool,
    pub rule_only: bool,
    pub is_suspended: bool,
    pub primary_pid: Option<u32>,
    pub inspect_key: Option<ProcessKey>,
    pub is_disabled: bool,
    pub fw_mode: Option<FirewallMode>,
    pub fw_rule_id: Option<String>,
    pub auto_rule: Option<AutoRule>,
    pub auto_rule_summary: Option<String>,
    pub auto_rule_detail: Option<String>,
    pub activities: AppActivities,
}

/// One publisher group in alphabetical order.
#[derive(Debug, Clone)]
pub struct PublisherGroup {
    pub key: String,
    pub label: String,
    pub is_unsigned: bool,
    pub is_disabled: bool,
    pub fw_rule: Option<AppRule>,
    pub apps: Vec<AppDirEntry>,
}

/// Returns `true` for real `.exe` paths, rejecting blank, non-`.exe`, and
/// truncated legacy `\Device\...` history rows.
pub fn is_valid_exe_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("device\\") || lower.starts_with("\\device\\") {
        return false;
    }
    let base = process_name(trimmed).trim();
    let base_lc = base.to_ascii_lowercase();
    base_lc.ends_with(".exe") && base_lc.len() > 4
}

fn publisher_sort_key(label: &str, is_unsigned: bool) -> (u8, String) {
    // Keep verified publishers alphabetical first and Unsigned cleanly at the end.
    (if is_unsigned { 1 } else { 0 }, label.to_ascii_lowercase())
}

fn summarize_auto_rule(rule: &AutoRule) -> (String, String) {
    let mut short_parts = Vec::new();
    let mut detail_parts = Vec::new();
    if let Some(p) = rule.priority {
        short_parts.push("Priority");
        detail_parts.push(format!("Priority: {}", priority_label(p)));
    }
    if rule.ecoqos {
        short_parts.push("Power saver");
        detail_parts.push("Power saver enabled".to_string());
    }
    if let Some(mask) = rule.affinity {
        if short_parts.is_empty() {
            short_parts.push("Affinity");
        }
        detail_parts.push(format!("Affinity mask: 0x{mask:X}"));
    }
    if rule.disable_detection {
        if short_parts.is_empty() {
            short_parts.push("Quiet");
        }
        detail_parts.push("Detection alerts disabled".to_string());
    }
    let badge = if short_parts.is_empty() {
        "Rule".to_string()
    } else if short_parts.len() == 1 {
        short_parts[0].to_string()
    } else {
        "Priority".to_string()
    };
    (badge, detail_parts.join(" · "))
}

fn priority_label(p: AutoPriority) -> &'static str {
    match p {
        AutoPriority::Idle => "Idle",
        AutoPriority::BelowNormal => "Below Normal",
        AutoPriority::Normal => "Normal",
        AutoPriority::AboveNormal => "Above Normal",
        AutoPriority::High => "High",
    }
}

fn fw_mode_label(mode: FirewallMode) -> &'static str {
    match mode {
        FirewallMode::AllowAll => "Allow All",
        FirewallMode::BlockInternet => "Block Internet",
        FirewallMode::LanOnly => "LAN Only",
        FirewallMode::BlockRemoteEndpoint => "Blocked target",
    }
}

fn build_activity_map(events: &[EventPin], processes: &[ProcessRecord]) -> HashMap<String, AppActivities> {
    let mut map: HashMap<String, AppActivities> = HashMap::new();
    for pin in events {
        let ev = resolve_event(pin, processes);
        let key = if let Some(p) = ev.proc_rec {
            if is_valid_exe_path(&p.image_path) {
                process_name(&p.image_path).to_ascii_lowercase()
            } else {
                continue;
            }
        } else if let Some(name) = ev.app_name {
            name.to_ascii_lowercase()
        } else {
            continue;
        };
        let entry = map.entry(key).or_default();
        match pin.kind {
            EventKind::WebcamAccess => {
                entry.camera = true;
                entry.camera_state.record(pin.timestamp_ms, is_privacy_start_event(pin));
            }
            EventKind::MicrophoneAccess => {
                entry.mic = true;
                entry.mic_state.record(pin.timestamp_ms, is_privacy_start_event(pin));
            }
            EventKind::LocationAccess => {
                entry.location = true;
                entry.location_state.record(pin.timestamp_ms, is_privacy_start_event(pin));
            }
            EventKind::NewConnection | EventKind::FirewallBlock => entry.network = true,
            EventKind::UnsignedLaunch => entry.unsigned = true,
            _ => {}
        }
    }
    map
}

fn entry_matches_filters(
    entry: &AppDirEntry,
    search_lc: &str,
    run_filter: AppsRunFilter,
    activity_filter: AppsActivityFilter,
    disabled_only: bool,
) -> bool {
    match run_filter {
        AppsRunFilter::All => {}
        AppsRunFilter::Running if !entry.is_running => return false,
        AppsRunFilter::Exited if !entry.is_exited => return false,
        _ => {}
    }
    if disabled_only && !entry.is_disabled {
        return false;
    }
    if !entry.activities.matches(activity_filter) {
        return false;
    }
    if !search_lc.is_empty()
        && !entry.display_name.to_ascii_lowercase().contains(search_lc)
        && !entry.exe_name.to_ascii_lowercase().contains(search_lc)
        && !entry.publisher_label.to_ascii_lowercase().contains(search_lc)
        && !entry.image_path.to_ascii_lowercase().contains(search_lc)
    {
        return false;
    }
    true
}

/// Builds stable, alphabetically sorted publisher groups combining live
/// processes, valid exited `.exe` history rows, and saved rules.
#[allow(clippy::too_many_arguments)]
pub fn build_publisher_groups(
    live_processes: &[ProcessRecord],
    history_processes: &[ProcessRecord],
    samples: &[ProcessSample],
    events: &[EventPin],
    rules: &RuleSet,
    auto_rules: &[AutoRule],
    disabled_apps: &HashSet<String>,
    disabled_publishers: &HashSet<String>,
    friendly_names: &HashMap<String, String>,
    search: &str,
    run_filter: AppsRunFilter,
    activity_filter: AppsActivityFilter,
    disabled_only: bool,
) -> Vec<PublisherGroup> {
    let sample_by_pid: HashMap<u32, &ProcessSample> =
        samples.iter().map(|s| (s.pid, s)).collect();
    let activities_by_exe = build_activity_map(events, live_processes);

    // Deduplicate entries by normalized exe path (or exe name when path is absent).
    let mut by_key: HashMap<String, AppDirEntry> = HashMap::new();
    let mut exe_to_key: HashMap<String, String> = HashMap::new();

    let mut ingest_record = |rec: &ProcessRecord, allow_protected: bool| {
        let valid_exe = is_valid_exe_path(&rec.image_path);
        let protected = is_protected_process(&rec.image_path);
        if !valid_exe && !(allow_protected && protected) {
            return;
        }
        let exe_name = process_name(&rec.image_path).trim().to_string();
        if exe_name.is_empty() {
            return;
        }
        let key = rec.image_path.trim().to_ascii_lowercase();
        let exe_lc = exe_name.to_ascii_lowercase();
        let pub_opt = clean_publisher_label(rec.publisher.as_deref());
        let is_unsigned = pub_opt.is_none()
            || matches!(
                rec.signature,
                SignatureStatus::Unsigned | SignatureStatus::Invalid
            );
        let publisher_label = pub_opt.unwrap_or(UNSIGNED_GROUP).to_string();
        let is_running = rec.end_time_ms.is_none();
        let is_suspended = is_running
            && sample_by_pid
                .get(&rec.pid)
                .is_some_and(|s| s.is_suspended);
        let display_name = friendly_names
            .get(&key)
            .filter(|s| !s.trim().is_empty())
            .cloned()
            .unwrap_or_else(|| exe_name.clone());

        let entry = by_key.entry(key.clone()).or_insert_with(|| AppDirEntry {
            id: key.clone(),
            display_name,
            exe_name: exe_name.clone(),
            image_path: rec.image_path.trim().to_string(),
            publisher_label,
            is_unsigned,
            protected,
            running_count: 0,
            is_running: false,
            is_exited: false,
            rule_only: false,
            is_suspended: false,
            primary_pid: None,
            inspect_key: None,
            is_disabled: false,
            fw_mode: None,
            fw_rule_id: None,
            auto_rule: None,
            auto_rule_summary: None,
            auto_rule_detail: None,
            activities: activities_by_exe.get(&exe_lc).copied().unwrap_or_default(),
        });
        exe_to_key.entry(exe_lc).or_insert(key);

        if is_running {
            entry.running_count += 1;
            entry.is_running = true;
            entry.is_exited = false;
            entry.is_suspended |= is_suspended;
            if entry.primary_pid.is_none() {
                entry.primary_pid = Some(rec.pid);
                entry.inspect_key = Some((rec.pid, rec.start_time_ms));
            }
        } else if !entry.is_running {
            entry.is_exited = true;
            if entry.inspect_key.is_none() {
                entry.inspect_key = Some((rec.pid, rec.start_time_ms));
            }
        }
    };

    for rec in live_processes {
        ingest_record(rec, rec.end_time_ms.is_none());
    }
    for rec in history_processes {
        if rec.end_time_ms.is_some() {
            ingest_record(rec, false);
        }
    }

    // Ensure apps with saved app-level WFP rules appear even if not running/seen.
    for rule in &rules.rules {
        if !rule.enabled || rule.match_publisher || !is_valid_exe_path(&rule.app_path) {
            continue;
        }
        let key = rule.app_path.trim().to_ascii_lowercase();
        if by_key.contains_key(&key) {
            continue;
        }
        let exe_name = process_name(&rule.app_path).trim().to_string();
        let exe_lc = exe_name.to_ascii_lowercase();
        let pub_opt = clean_publisher_label(rule.publisher.as_deref());
        let is_unsigned = pub_opt.is_none();
        let publisher_label = pub_opt.unwrap_or(UNSIGNED_GROUP).to_string();
        let display_name = friendly_names
            .get(&key)
            .cloned()
            .unwrap_or_else(|| exe_name.clone());
        exe_to_key.entry(exe_lc.clone()).or_insert_with(|| key.clone());
        by_key.insert(
            key.clone(),
            AppDirEntry {
                id: key,
                display_name,
                exe_name,
                image_path: rule.app_path.trim().to_string(),
                publisher_label,
                is_unsigned,
                protected: is_protected_process(&rule.app_path),
                running_count: 0,
                is_running: false,
                is_exited: false,
                rule_only: true,
                is_suspended: false,
                primary_pid: None,
                inspect_key: None,
                is_disabled: false,
                fw_mode: None,
                fw_rule_id: None,
                auto_rule: None,
                auto_rule_summary: None,
                auto_rule_detail: None,
                activities: activities_by_exe.get(&exe_lc).copied().unwrap_or_default(),
            },
        );
    }

    // Ensure IFEO-disabled apps appear even if not running/seen.
    for disabled_name in disabled_apps {
        let exe_lc = disabled_name.trim().to_ascii_lowercase();
        if !exe_lc.ends_with(".exe") || exe_to_key.contains_key(&exe_lc) {
            continue;
        }
        let key = format!("rule:{exe_lc}");
        exe_to_key.insert(exe_lc.clone(), key.clone());
        by_key.insert(
            key.clone(),
            AppDirEntry {
                id: key,
                display_name: disabled_name.trim().to_string(),
                exe_name: disabled_name.trim().to_string(),
                image_path: String::new(),
                publisher_label: UNSIGNED_GROUP.to_string(),
                is_unsigned: true,
                protected: false,
                running_count: 0,
                is_running: false,
                is_exited: false,
                rule_only: true,
                is_suspended: false,
                primary_pid: None,
                inspect_key: None,
                is_disabled: true,
                fw_mode: None,
                fw_rule_id: None,
                auto_rule: None,
                auto_rule_summary: None,
                auto_rule_detail: None,
                activities: activities_by_exe.get(&exe_lc).copied().unwrap_or_default(),
            },
        );
    }

    // Ensure apps with non-wildcard enabled AutoRules appear even if not running/seen.
    for ar in auto_rules {
        if !ar.enabled || ar.exe.trim() == "*" || ar.exe.trim().is_empty() {
            continue;
        }
        let exe_name = process_name(ar.exe.trim()).to_string();
        let exe_lc = exe_name.to_ascii_lowercase();
        if !exe_lc.ends_with(".exe") || exe_to_key.contains_key(&exe_lc) {
            continue;
        }
        let path = ar.path.clone().unwrap_or_default();
        let key = if !path.is_empty() {
            path.to_ascii_lowercase()
        } else {
            format!("rule:{exe_lc}")
        };
        let pub_opt = clean_publisher_label(ar.publisher.as_deref());
        let is_unsigned = pub_opt.is_none();
        exe_to_key.insert(exe_lc.clone(), key.clone());
        by_key.insert(
            key.clone(),
            AppDirEntry {
                id: key,
                display_name: exe_name.clone(),
                exe_name,
                image_path: path,
                publisher_label: pub_opt.unwrap_or(UNSIGNED_GROUP).to_string(),
                is_unsigned,
                protected: false,
                running_count: 0,
                is_running: false,
                is_exited: false,
                rule_only: true,
                is_suspended: false,
                primary_pid: None,
                inspect_key: None,
                is_disabled: false,
                fw_mode: None,
                fw_rule_id: None,
                auto_rule: None,
                auto_rule_summary: None,
                auto_rule_detail: None,
                activities: activities_by_exe.get(&exe_lc).copied().unwrap_or_default(),
            },
        );
    }

    // Attach active IFEO, WFP, and AutoRule flags to every entry.
    let mut pub_rules: HashMap<String, AppRule> = HashMap::new();
    for rule in &rules.rules {
        if rule.enabled && rule.match_publisher {
            if let Some(p) = clean_publisher_label(rule.publisher.as_deref()) {
                pub_rules.insert(p.to_ascii_lowercase(), rule.clone());
            }
        }
    }

    let search_lc = search.trim().to_ascii_lowercase();
    let mut grouped: HashMap<String, PublisherGroup> = HashMap::new();

    for mut entry in by_key.into_values() {
        let exe_lc = entry.exe_name.to_ascii_lowercase();
        let pub_lc = entry.publisher_label.to_ascii_lowercase();
        if entry.is_unsigned {
            entry.activities.unsigned = true;
        }
        entry.is_disabled = disabled_apps.contains(&exe_lc)
            || (!entry.is_unsigned && disabled_publishers.contains(&pub_lc));

        if !entry.image_path.is_empty() {
            if let Some(r) = matching_rule(rules, &entry.image_path) {
                if r.mode != FirewallMode::AllowAll {
                    entry.fw_mode = Some(r.mode);
                }
                entry.fw_rule_id = Some(r.id.clone());
            }
        }
        if entry.fw_mode.is_none() && !entry.is_unsigned {
            if let Some(pr) = pub_rules.get(&pub_lc) {
                if pr.mode != FirewallMode::AllowAll {
                    entry.fw_mode = Some(pr.mode);
                }
            }
        }

        if let Some(ar) = auto_rules.iter().find(|r| {
            r.enabled
                && r.exe.trim() != "*"
                && rule_matches(
                    r,
                    &entry.exe_name,
                    &entry.image_path,
                    (!entry.is_unsigned).then_some(entry.publisher_label.as_str()),
                )
        }) {
            let (badge, detail) = summarize_auto_rule(ar);
            entry.auto_rule_summary = Some(badge);
            entry.auto_rule_detail = Some(detail);
            entry.auto_rule = Some(ar.clone());
        }

        if !entry_matches_filters(
            &entry,
            &search_lc,
            run_filter,
            activity_filter,
            disabled_only,
        ) {
            continue;
        }

        let gkey = if entry.is_unsigned {
            "pub:__unsigned__".to_string()
        } else {
            format!("pub:{pub_lc}")
        };
        let group = grouped.entry(gkey.clone()).or_insert_with(|| PublisherGroup {
            key: gkey,
            label: if entry.is_unsigned {
                UNSIGNED_GROUP.to_string()
            } else {
                entry.publisher_label.clone()
            },
            is_unsigned: entry.is_unsigned,
            is_disabled: !entry.is_unsigned && disabled_publishers.contains(&pub_lc),
            fw_rule: (!entry.is_unsigned)
                .then(|| pub_rules.get(&pub_lc).cloned())
                .flatten(),
            apps: Vec::new(),
        });
        group.apps.push(entry);
    }

    let mut groups: Vec<PublisherGroup> = grouped.into_values().collect();
    for g in &mut groups {
        g.apps.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
                .then_with(|| a.exe_name.to_ascii_lowercase().cmp(&b.exe_name.to_ascii_lowercase()))
        });
    }
    groups.sort_by(|a, b| {
        publisher_sort_key(&a.label, a.is_unsigned).cmp(&publisher_sort_key(&b.label, b.is_unsigned))
    });
    groups
}

/// Renders the calm Apps & rules directory for `ShellTab::Apps`.
#[allow(clippy::too_many_arguments)]
pub fn render_apps_directory(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut AppsDirState,
    groups: &[PublisherGroup],
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    background: &Background,
) -> Option<TableEvent> {
    if let Some(expand) = state.pending_expand_all.take() {
        if expand {
            state.collapsed_publishers.clear();
        } else {
            state.collapsed_publishers = groups.iter().map(|g| g.key.clone()).collect();
        }
    }

    let mut event_out: Option<TableEvent> = None;
    let prev_app_menu = state.open_app_menu.as_ref().map(|(k, _)| k.clone());
    let prev_pub_menu = state.open_pub_menu.as_ref().map(|(k, _)| k.clone());
    let outer_w = ui.available_width().max(120.0);
    let inner_w = (outer_w - 22.0).max(90.0);

    theme.card_frame(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
        ui.set_max_width(inner_w);

        if groups.is_empty() {
            ui.add_space(16.0);
            ui.vertical_centered(|ui| {
                ui.label(
                    egui::RichText::new("No apps match these filters.")
                        .size(type_scale::BODY)
                        .color(theme.palette.text_secondary),
                );
            });
            ui.add_space(16.0);
            return;
        }

        let max_h = (ui.available_height() - 4.0).max(180.0);
        egui::ScrollArea::vertical()
            .id_salt("apps_directory_vscroll")
            .max_height(max_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(inner_w - 6.0);
                ui.spacing_mut().item_spacing.y = 2.0;

                match state.grouping {
                    AppsGrouping::Publisher => {
                        for group in groups {
                            let collapsed = state.collapsed_publishers.contains(&group.key);
                            render_publisher_header(ui, theme, state, group, collapsed);
                            if !collapsed {
                                for app in &group.apps {
                                    render_app_row(
                                        ui,
                                        theme,
                                        state,
                                        app,
                                        icon_textures,
                                        true,
                                        &mut event_out,
                                    );
                                }
                                ui.add_space(4.0);
                            }
                        }
                    }
                    AppsGrouping::Flat => {
                        let mut flat: Vec<&AppDirEntry> =
                            groups.iter().flat_map(|g| g.apps.iter()).collect();
                        flat.sort_by(|a, b| {
                            a.display_name
                                .to_ascii_lowercase()
                                .cmp(&b.display_name.to_ascii_lowercase())
                                .then_with(|| {
                                    a.exe_name
                                        .to_ascii_lowercase()
                                        .cmp(&b.exe_name.to_ascii_lowercase())
                                })
                        });
                        for app in flat {
                            render_app_row(
                                ui,
                                theme,
                                state,
                                app,
                                icon_textures,
                                false,
                                &mut event_out,
                            );
                        }
                    }
                }
            });
    });

    // Render stationary popups outside the scroll loop so live updates never shift them.
    if let Some((app_id, anchor)) = state.open_app_menu.clone() {
        let target = groups
            .iter()
            .flat_map(|g| g.apps.iter())
            .find(|a| a.id == app_id);
        if let Some(app) = target {
            let viewport = ui.ctx().content_rect();
            let clamped = clamp_menu_anchor(anchor, egui::vec2(210.0, 290.0), viewport);
            let mut close = false;
            let area = egui::Area::new(egui::Id::unique("apps_dir_row_menu"))
                .order(egui::Order::Foreground)
                .fixed_pos(clamped)
                .show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style())
                        .fill(theme.palette.tokens.card)
                        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(6))
                        .show(ui, |ui| {
                            if render_app_menu_contents(
                                ui,
                                theme,
                                state,
                                app,
                                background,
                                &mut event_out,
                            ) {
                                close = true;
                            }
                        });
                });
            let opened_this_frame = prev_app_menu.as_deref() != Some(app_id.as_str());
            let esc = ui.input(|i| i.key_pressed(egui::Key::Escape));
            let outside_click = !opened_this_frame
                && ui.input(|i| i.pointer.any_click())
                && !ui
                    .input(|i| i.pointer.interact_pos())
                    .is_some_and(|p| area.response.rect.expand(2.0).contains(p));
            if close || esc || outside_click {
                state.open_app_menu = None;
                state.armed_app_action = None;
            }
        } else {
            state.open_app_menu = None;
            state.armed_app_action = None;
        }
    }

    if let Some((pub_key, anchor)) = state.open_pub_menu.clone() {
        if let Some(group) = groups.iter().find(|g| g.key == pub_key) {
            let viewport = ui.ctx().content_rect();
            let clamped = clamp_menu_anchor(anchor, egui::vec2(220.0, 170.0), viewport);
            let mut close = false;
            let area = egui::Area::new(egui::Id::unique("apps_dir_pub_menu"))
                .order(egui::Order::Foreground)
                .fixed_pos(clamped)
                .show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style())
                        .fill(theme.palette.tokens.card)
                        .stroke(egui::Stroke::new(1.0, theme.palette.tokens.border))
                        .corner_radius(egui::CornerRadius::same(8))
                        .inner_margin(egui::Margin::same(6))
                        .show(ui, |ui| {
                            if render_publisher_menu_contents(ui, theme, state, group, background) {
                                close = true;
                            }
                        });
                });
            let opened_this_frame = prev_pub_menu.as_deref() != Some(pub_key.as_str());
            let esc = ui.input(|i| i.key_pressed(egui::Key::Escape));
            let outside_click = !opened_this_frame
                && ui.input(|i| i.pointer.any_click())
                && !ui
                    .input(|i| i.pointer.interact_pos())
                    .is_some_and(|p| area.response.rect.expand(2.0).contains(p));
            if close || esc || outside_click {
                state.open_pub_menu = None;
                state.armed_pub_action = None;
            }
        } else {
            state.open_pub_menu = None;
            state.armed_pub_action = None;
        }
    }

    event_out
}

fn render_publisher_header(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut AppsDirState,
    group: &PublisherGroup,
    collapsed: bool,
) {
    let row_h = 28.0;
    let avail_w = ui.available_width();
    let (row_rect, row_resp) =
        ui.allocate_exact_size(egui::vec2(avail_w, row_h), egui::Sense::click());
    if row_resp.hovered() {
        ui.painter().rect_filled(
            row_rect,
            egui::CornerRadius::same(6),
            theme.palette.text.gamma_multiply(0.05),
        );
    }

    let mut menu_rect = egui::Rect::NOTHING;
    let mut x = row_rect.min.x + 6.0;
    let chevron = if collapsed { "▸" } else { "▾" };
    ui.painter().text(
        egui::pos2(x + 6.0, row_rect.center().y),
        egui::Align2::CENTER_CENTER,
        chevron,
        egui::FontId::proportional(type_scale::BODY),
        theme.palette.text_secondary,
    );
    x += 18.0;

    let label_color = if group.is_unsigned {
        theme.palette.text_secondary
    } else {
        theme.palette.text
    };
    let galley = ui.painter().layout_no_wrap(
        group.label.clone(),
        egui::FontId::proportional(type_scale::BODY),
        label_color,
    );
    let label_w = galley.size().x;
    ui.painter().galley(
        egui::pos2(x, row_rect.center().y - galley.size().y * 0.5),
        galley,
        label_color,
    );
    x += label_w + 8.0;

    let count_text = format!(
        "{} app{}",
        group.apps.len(),
        if group.apps.len() == 1 { "" } else { "s" }
    );
    ui.painter().text(
        egui::pos2(x, row_rect.center().y),
        egui::Align2::LEFT_CENTER,
        count_text,
        egui::FontId::proportional(type_scale::MICRO),
        theme.palette.text_secondary,
    );

    // Right side: optional publisher-level badges + compact actions trigger.
    let mut rx = row_rect.max.x - 6.0;
    if !group.is_unsigned {
        menu_rect = egui::Rect::from_center_size(
            egui::pos2(rx - 13.0, row_rect.center().y),
            egui::vec2(26.0, 20.0),
        );
        let menu_resp = ui.interact(
            menu_rect,
            ui.scope_id().with(("pub_menu_btn", &group.key)),
            egui::Sense::click(),
        );
        if menu_resp.hovered() || state.open_pub_menu.as_ref().is_some_and(|(k, _)| k == &group.key)
        {
            ui.painter().rect_filled(
                menu_rect,
                egui::CornerRadius::same(6),
                theme.pill_track(),
            );
        }
        ui.painter().text(
            menu_rect.center(),
            egui::Align2::CENTER_CENTER,
            "⋯",
            egui::FontId::proportional(type_scale::BODY),
            theme.palette.text_secondary,
        );
        if menu_resp.clicked() {
            state.open_app_menu = None;
            state.armed_pub_action = None;
            state.open_pub_menu = Some((
                group.key.clone(),
                egui::pos2(menu_rect.min.x - 190.0, menu_rect.max.y + 4.0),
            ));
            return;
        }
        rx = menu_rect.min.x - 6.0;
    }

    if let Some(ref rule) = group.fw_rule {
        if rule.mode != FirewallMode::AllowAll {
            let bw = paint_status_chip(
                ui.painter(),
                rx,
                row_rect.center().y,
                "Blocked",
                theme.palette.danger,
            );
            rx -= bw + 6.0;
        }
    }
    if group.is_disabled {
        paint_status_chip(
            ui.painter(),
            rx,
            row_rect.center().y,
            "Disabled",
            theme.palette.danger,
        );
    }

    let pointer_in_menu = menu_rect != egui::Rect::NOTHING
        && row_resp
            .interact_pointer_pos()
            .is_some_and(|p| menu_rect.contains(p));
    if row_resp.clicked() && !pointer_in_menu {
        if collapsed {
            state.collapsed_publishers.remove(&group.key);
        } else {
            state.collapsed_publishers.insert(group.key.clone());
        }
    }
}

fn render_app_row(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut AppsDirState,
    app: &AppDirEntry,
    icon_textures: &HashMap<String, Option<egui::TextureHandle>>,
    indented: bool,
    event_out: &mut Option<TableEvent>,
) {
    let row_h = crate::theme::space::ROW_APPS;
    let avail_w = ui.available_width();
    let indent = if indented { 16.0 } else { 4.0 };
    let (row_rect, row_resp) =
        ui.allocate_exact_size(egui::vec2(avail_w, row_h), egui::Sense::click());
    let hovered = row_resp.hovered();
    if hovered {
        ui.painter().rect_filled(
            row_rect,
            egui::CornerRadius::same(crate::theme::radius::SM as u8),
            theme.palette.text.gamma_multiply(0.05),
        );
    }
    // Hairline divider below row for calm visual separation.
    ui.painter().line_segment(
        [
            egui::pos2(row_rect.min.x + indent, row_rect.max.y),
            egui::pos2(row_rect.max.x - 4.0, row_rect.max.y),
        ],
        egui::Stroke::new(1.0, theme.border_subtle()),
    );

    // Compact actions pill on the left.
    let pill_rect = egui::Rect::from_center_size(
        egui::pos2(row_rect.min.x + indent + 15.0, row_rect.center().y),
        egui::vec2(30.0, 26.0),
    );
    let pill_resp = ui.interact(
        pill_rect,
        ui.scope_id().with(("app_dir_pill", &app.id)),
        egui::Sense::click(),
    );
    let menu_open = state.open_app_menu.as_ref().is_some_and(|(id, _)| id == &app.id);
    ui.painter().rect_filled(
        pill_rect,
        egui::CornerRadius::same(6),
        if pill_resp.hovered() || menu_open {
            theme.palette.accent.gamma_multiply(0.20)
        } else {
            theme.pill_track()
        },
    );
    ui.painter().rect_stroke(
        pill_rect,
        egui::CornerRadius::same(6),
        egui::Stroke::new(
            1.0,
            if pill_resp.hovered() || menu_open {
                theme.palette.accent.gamma_multiply(0.55)
            } else {
                theme.palette.tokens.border.gamma_multiply(0.6)
            },
        ),
        egui::StrokeKind::Inside,
    );
    ui.painter().text(
        pill_rect.center(),
        egui::Align2::CENTER_CENTER,
        "⋯",
        egui::FontId::proportional(type_scale::BODY),
        if pill_resp.hovered() || menu_open {
            theme.palette.text
        } else {
            theme.palette.text_secondary
        },
    );

    if pill_resp.on_hover_text("Actions & rules").clicked() {
        state.open_pub_menu = None;
        state.armed_app_action = None;
        state.open_app_menu = Some((
            app.id.clone(),
            egui::pos2(pill_rect.min.x, pill_rect.max.y + 4.0),
        ));
    }

    // App icon (24 px).
    let icon_rect = egui::Rect::from_center_size(
        egui::pos2(pill_rect.max.x + 21.0, row_rect.center().y),
        egui::vec2(24.0, 24.0),
    );
    let mut icon_ui = ui.new_child(egui::UiBuilder::new().max_rect(icon_rect));
    paint_app_badge_sized(
        &mut icon_ui,
        theme,
        icon_textures,
        &app.image_path,
        &app.exe_name,
        !app.is_running,
        24.0,
    );

    // Right side: active status badges + subtle monochrome activity icons.
    let mut rx = row_rect.max.x - 8.0;
    if let Some(ref summary) = app.auto_rule_summary {
        let bw = paint_status_chip(ui.painter(), rx, row_rect.center().y, summary, theme.palette.accent);
        if let Some(ref detail) = app.auto_rule_detail {
            let chip_rect = egui::Rect::from_min_max(
                egui::pos2(rx - bw, row_rect.center().y - 9.0),
                egui::pos2(rx, row_rect.center().y + 9.0),
            );
            ui.interact(chip_rect, ui.scope_id().with(("pri_tip", &app.id)), egui::Sense::hover())
                .on_hover_text(detail);
        }
        rx -= bw + 5.0;
    }
    if let Some(mode) = app.fw_mode {
        let bw = paint_status_chip(ui.painter(), rx, row_rect.center().y, "Blocked", theme.palette.danger);
        let chip_rect = egui::Rect::from_min_max(
            egui::pos2(rx - bw, row_rect.center().y - 9.0),
            egui::pos2(rx, row_rect.center().y + 9.0),
        );
        ui.interact(chip_rect, ui.scope_id().with(("fw_tip", &app.id)), egui::Sense::hover())
            .on_hover_text(format!("Firewall rule: {}", fw_mode_label(mode)));
        rx -= bw + 5.0;
    }
    if app.is_disabled {
        let bw = paint_status_chip(ui.painter(), rx, row_rect.center().y, "Disabled", theme.palette.danger);
        let chip_rect = egui::Rect::from_min_max(
            egui::pos2(rx - bw, row_rect.center().y - 9.0),
            egui::pos2(rx, row_rect.center().y + 9.0),
        );
        ui.interact(chip_rect, ui.scope_id().with(("dis_tip", &app.id)), egui::Sense::hover())
            .on_hover_text("Blocked from launching");
        rx -= bw + 5.0;
    }

    // Distinct privacy icons (active glowing pill vs muted past icon) + network icon.
    let net_color = theme.palette.text_secondary.gamma_multiply(0.84);
    let activity_defs = [
        (app.activities.network, Icon::Globe, false, "Network activity recorded".to_string()),
        (
            app.activities.location,
            Icon::Location,
            app.activities.location_state.active,
            format_privacy_tooltip("Location", app.activities.location_state),
        ),
        (
            app.activities.mic,
            Icon::Mic,
            app.activities.mic_state.active,
            format_privacy_tooltip("Microphone", app.activities.mic_state),
        ),
        (
            app.activities.camera,
            Icon::Camera,
            app.activities.camera_state.active,
            format_privacy_tooltip("Camera", app.activities.camera_state),
        ),
    ];
    for (present, icon, active, tip) in activity_defs {
        if !present {
            continue;
        }
        let ir = egui::Rect::from_center_size(
            egui::pos2(rx - 10.0, row_rect.center().y),
            egui::vec2(18.0, 18.0),
        );
        let col = if matches!(icon, Icon::Globe) {
            net_color
        } else {
            privacy_icon_color(theme, icon, active)
        };
        if active {
            ui.painter().rect_filled(
                ir.expand(2.0),
                egui::CornerRadius::same(5),
                col.gamma_multiply(0.18),
            );
            ui.painter().rect_stroke(
                ir.expand(2.0),
                egui::CornerRadius::same(5),
                egui::Stroke::new(1.0, col.gamma_multiply(0.55)),
                egui::StrokeKind::Inside,
            );
        }
        paint_icon(ui.painter(), ir, icon, col, if active { 1.65 } else { 1.35 });
        ui.interact(ir, ui.scope_id().with(("act_tip", &app.id, icon as u8)), egui::Sense::hover())
            .on_hover_text(tip);
        rx -= 24.0;
    }

    // Friendly name + instance count + subtle running/exited indicator.
    let mut tx = icon_rect.max.x + 8.0;
    let max_text_x = (rx - 10.0).max(tx + 40.0);
    let name_color = if app.is_running {
        theme.palette.text
    } else {
        theme.palette.text_secondary
    };
    let name_galley = ui.painter().layout_no_wrap(
        app.display_name.clone(),
        egui::FontId::proportional(type_scale::BODY),
        name_color,
    );
    let clipped = ui.painter().with_clip_rect(egui::Rect::from_min_max(
        egui::pos2(tx, row_rect.min.y),
        egui::pos2(max_text_x, row_rect.max.y),
    ));
    clipped.galley(
        egui::pos2(tx, row_rect.center().y - name_galley.size().y * 0.5),
        name_galley.clone(),
        name_color,
    );
    tx += name_galley.size().x + 6.0;

    if app.running_count > 1 && tx + 24.0 < max_text_x {
        let count_g = ui.painter().layout_no_wrap(
            format!("×{}", app.running_count),
            egui::FontId::monospace(type_scale::MICRO),
            theme.palette.text_secondary,
        );
        ui.painter().galley(
            egui::pos2(tx, row_rect.center().y - count_g.size().y * 0.5),
            count_g.clone(),
            theme.palette.text_secondary,
        );
        tx += count_g.size().x + 7.0;
    }

    if tx + 10.0 < max_text_x {
        if app.is_running {
            let dot_c = egui::pos2(tx + 3.0, row_rect.center().y);
            ui.painter()
                .circle_filled(dot_c, 3.0, theme.chart.net_down);
        } else {
            let tag = if app.rule_only {
                "Rule"
            } else if app.is_exited {
                "Exited"
            } else {
                "Idle"
            };
            ui.painter().text(
                egui::pos2(tx, row_rect.center().y),
                egui::Align2::LEFT_CENTER,
                tag,
                egui::FontId::proportional(type_scale::MICRO),
                theme.palette.text_secondary.gamma_multiply(0.75),
            );
        }
    }

    let hover_tip = if !app.image_path.is_empty() {
        if app.display_name != app.exe_name {
            format!("{}\n{}\n{}", app.display_name, app.exe_name, app.image_path)
        } else {
            format!("{}\n{}", app.exe_name, app.image_path)
        }
    } else {
        app.exe_name.clone()
    };
    let row_resp = row_resp.on_hover_text(hover_tip);

    let on_pill = row_resp
        .interact_pointer_pos()
        .is_some_and(|p| pill_rect.contains(p));
    if row_resp.clicked() && !on_pill {
        if let Some(key) = app.inspect_key {
            *event_out = Some(TableEvent::Selected(key));
        }
    } else if row_resp.secondary_clicked() {
        if let Some(pos) = row_resp.interact_pointer_pos() {
            state.open_pub_menu = None;
            state.armed_app_action = None;
            state.open_app_menu = Some((app.id.clone(), pos));
        }
    }
}

fn paint_status_chip(
    painter: &egui::Painter,
    right_x: f32,
    center_y: f32,
    label: &str,
    accent: egui::Color32,
) -> f32 {
    let galley = painter.layout_no_wrap(
        label.to_string(),
        egui::FontId::proportional(type_scale::MICRO),
        accent,
    );
    let w = galley.size().x + 12.0;
    let rect = egui::Rect::from_min_max(
        egui::pos2(right_x - w, center_y - 9.0),
        egui::pos2(right_x, center_y + 9.0),
    );
    painter.rect_filled(rect, egui::CornerRadius::same(9), accent.gamma_multiply(0.15));
    painter.rect_stroke(
        rect,
        egui::CornerRadius::same(9),
        egui::Stroke::new(1.0, accent.gamma_multiply(0.45)),
        egui::StrokeKind::Inside,
    );
    painter.galley(
        egui::pos2(rect.center().x - galley.size().x * 0.5, center_y - galley.size().y * 0.5),
        galley,
        accent,
    );
    w
}

fn render_app_menu_contents(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut AppsDirState,
    app: &AppDirEntry,
    background: &Background,
    event_out: &mut Option<TableEvent>,
) -> bool {
    let mut close = false;
    ui.set_min_width(196.0);
    ui.spacing_mut().item_spacing.y = 2.0;

    if menu_item_btn(
        ui,
        theme,
        "Inspect",
        theme.palette.text,
        app.inspect_key.is_some(),
        app.inspect_key
            .is_none()
            .then_some("No live or recorded process instance to inspect"),
    ) {
        if let Some(key) = app.inspect_key {
            *event_out = Some(TableEvent::Selected(key));
        }
        close = true;
    }

    ui.separator();

    let can_live = app.is_running && !app.protected && app.primary_pid.is_some();
    if let Some(pid) = app.primary_pid {
        let pause_lbl = if app.is_suspended { "Resume" } else { "Pause" };
        if menu_item_btn(ui, theme, pause_lbl, theme.palette.text, can_live, None) {
            if app.is_suspended {
                background.send(UiCommand::ResumeProcess { pid });
            } else {
                background.send(UiCommand::SuspendProcess { pid });
            }
            close = true;
        }
        let end_armed = state.armed_app_action == Some((app.id.clone(), AppDangerAction::EndTask));
        if menu_item_btn(
            ui,
            theme,
            if end_armed { "Confirm End Task?" } else { "End Task" },
            theme.palette.danger,
            can_live,
            None,
        ) {
            if end_armed {
                background.send(UiCommand::KillProcess { pid });
                state.armed_app_action = None;
                close = true;
            } else {
                state.armed_app_action = Some((app.id.clone(), AppDangerAction::EndTask));
            }
        }
        let tree_armed = state.armed_app_action == Some((app.id.clone(), AppDangerAction::EndTree));
        if menu_item_btn(
            ui,
            theme,
            if tree_armed { "Confirm End Tree?" } else { "End Tree" },
            theme.palette.danger,
            can_live,
            None,
        ) {
            if tree_armed {
                background.send(UiCommand::KillTree { pid });
                state.armed_app_action = None;
                close = true;
            } else {
                state.armed_app_action = Some((app.id.clone(), AppDangerAction::EndTree));
            }
        }
    }

    if app.is_disabled {
        if menu_item_btn(
            ui,
            theme,
            "Unblock launch",
            theme.palette.success,
            !app.protected,
            Some("Re-enable launches and safely remove Garud's IFEO launch block"),
        ) {
            background.send(UiCommand::EnableApp {
                image_name: app.exe_name.clone(),
            });
            state.armed_app_action = None;
            close = true;
        }
    } else {
        let dis_armed =
            state.armed_app_action == Some((app.id.clone(), AppDangerAction::DisableApp));
        if menu_item_btn(
            ui,
            theme,
            if dis_armed {
                "Confirm Block Launch?"
            } else {
                "Block launch"
            },
            theme.palette.danger,
            !app.protected,
            app.protected.then_some("Protected Windows process — action disabled"),
        ) {
            if dis_armed {
                background.send(UiCommand::DisableApp {
                    image_name: app.exe_name.clone(),
                });
                state.armed_app_action = None;
                close = true;
            } else {
                state.armed_app_action = Some((app.id.clone(), AppDangerAction::DisableApp));
            }
        }
    }

    // Network firewall controls (existing WFP rule IPC).
    let can_fw = !app.protected && app.image_path.contains('\\');
    ui.separator();
    ui.menu_button("Block Network", |ui| {
        if ui.button("Block Internet").clicked() && can_fw {
            background.send(UiCommand::SetAppRule(Box::new(AppRule {
                id: app
                    .fw_rule_id
                    .clone()
                    .unwrap_or_else(|| rule_id_for_path(&app.image_path)),
                app_path: app.image_path.clone(),
                publisher: (!app.is_unsigned).then(|| app.publisher_label.clone()),
                mode: FirewallMode::BlockInternet,
                blocked: Vec::new(),
                enabled: true,
                match_publisher: false,
            })));
            ui.close();
            close = true;
        }
        if ui.button("LAN Only").clicked() && can_fw {
            background.send(UiCommand::SetAppRule(Box::new(AppRule {
                id: app
                    .fw_rule_id
                    .clone()
                    .unwrap_or_else(|| rule_id_for_path(&app.image_path)),
                app_path: app.image_path.clone(),
                publisher: (!app.is_unsigned).then(|| app.publisher_label.clone()),
                mode: FirewallMode::LanOnly,
                blocked: Vec::new(),
                enabled: true,
                match_publisher: false,
            })));
            ui.close();
            close = true;
        }
        if let Some(ref rid) = app.fw_rule_id {
            if ui.button("Allow All (remove rule)").clicked() {
                background.send(UiCommand::DeleteAppRule { id: rid.clone() });
                ui.close();
                close = true;
            }
        }
    });

    // Performance controls (existing AutoRule IPC).
    ui.menu_button("Priority / Power saver", |ui| {
        for p in [
            AutoPriority::Idle,
            AutoPriority::BelowNormal,
            AutoPriority::Normal,
            AutoPriority::AboveNormal,
            AutoPriority::High,
        ] {
            let selected = app.auto_rule.as_ref().and_then(|r| r.priority) == Some(p);
            if ui.selectable_label(selected, priority_label(p)).clicked() && !app.protected {
                let mut rule = app.auto_rule.clone().unwrap_or_else(|| AutoRule {
                    id: format!("app_{}", rule_id_for_path(&app.exe_name)),
                    exe: app.exe_name.clone(),
                    path: (!app.image_path.is_empty()).then(|| app.image_path.clone()),
                    publisher: (!app.is_unsigned).then(|| app.publisher_label.clone()),
                    enabled: true,
                    ..AutoRule::default()
                });
                rule.priority = Some(p);
                rule.enabled = true;
                background.send(UiCommand::SetAutoRule(Box::new(rule)));
                ui.close();
                close = true;
            }
        }
        let eco_now = app.auto_rule.as_ref().is_some_and(|r| r.ecoqos);
        if ui.checkbox(&mut { eco_now }, "Power saver").changed() && !app.protected {
            let mut rule = app.auto_rule.clone().unwrap_or_else(|| AutoRule {
                id: format!("app_{}", rule_id_for_path(&app.exe_name)),
                exe: app.exe_name.clone(),
                path: (!app.image_path.is_empty()).then(|| app.image_path.clone()),
                publisher: (!app.is_unsigned).then(|| app.publisher_label.clone()),
                enabled: true,
                ..AutoRule::default()
            });
            rule.ecoqos = !eco_now;
            rule.enabled = true;
            if rule.has_effect() {
                background.send(UiCommand::SetAutoRule(Box::new(rule)));
            } else {
                background.send(UiCommand::DeleteAutoRule { id: rule.id });
            }
            ui.close();
            close = true;
        }
        if let Some(ref existing) = app.auto_rule {
            if ui.button("Clear override").clicked() {
                background.send(UiCommand::DeleteAutoRule {
                    id: existing.id.clone(),
                });
                ui.close();
                close = true;
            }
        }
    });

    ui.separator();

    let can_folder = app.image_path.contains('\\');
    if menu_item_btn(ui, theme, "Open folder", theme.palette.text, can_folder, None) {
        let _ = std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", app.image_path))
            .spawn();
        close = true;
    }
    if menu_item_btn(
        ui,
        theme,
        "Copy path",
        theme.palette.text,
        !app.image_path.is_empty(),
        None,
    ) {
        ui.ctx().copy_text(app.image_path.clone());
        close = true;
    }
    if menu_item_btn(ui, theme, "Mute alerts", theme.palette.text, true, None) {
        *event_out = Some(TableEvent::MuteAlerts(app.exe_name.clone()));
        close = true;
    }

    close
}

fn render_publisher_menu_contents(
    ui: &mut egui::Ui,
    theme: &Theme,
    state: &mut AppsDirState,
    group: &PublisherGroup,
    background: &Background,
) -> bool {
    let mut close = false;
    ui.set_min_width(210.0);
    ui.spacing_mut().item_spacing.y = 2.0;

    let collapsed = state.collapsed_publishers.contains(&group.key);
    if menu_item_btn(
        ui,
        theme,
        if collapsed { "Expand group" } else { "Collapse group" },
        theme.palette.text,
        true,
        None,
    ) {
        if collapsed {
            state.collapsed_publishers.remove(&group.key);
        } else {
            state.collapsed_publishers.insert(group.key.clone());
        }
        close = true;
    }

    if let Some(sample_app) = group.apps.iter().find(|a| !a.protected && a.image_path.contains('\\')) {
        ui.separator();
        let pub_rule_id = group
            .fw_rule
            .as_ref()
            .map(|r| r.id.clone())
            .unwrap_or_else(|| format!("pub_{}", rule_id_for_path(&group.label)));
        if menu_item_btn(
            ui,
            theme,
            "Block Internet (Publisher)",
            theme.palette.danger,
            true,
            Some("Blocks network access for verified apps signed by this publisher"),
        ) {
            background.send(UiCommand::SetAppRule(Box::new(AppRule {
                id: pub_rule_id.clone(),
                app_path: sample_app.image_path.clone(),
                publisher: Some(group.label.clone()),
                mode: FirewallMode::BlockInternet,
                blocked: Vec::new(),
                enabled: true,
                match_publisher: true,
            })));
            close = true;
        }
        if menu_item_btn(
            ui,
            theme,
            "LAN Only (Publisher)",
            theme.palette.text,
            true,
            Some("Allows only LAN traffic for verified apps signed by this publisher"),
        ) {
            background.send(UiCommand::SetAppRule(Box::new(AppRule {
                id: pub_rule_id,
                app_path: sample_app.image_path.clone(),
                publisher: Some(group.label.clone()),
                mode: FirewallMode::LanOnly,
                blocked: Vec::new(),
                enabled: true,
                match_publisher: true,
            })));
            close = true;
        }
        if let Some(ref existing) = group.fw_rule {
            if menu_item_btn(
                ui,
                theme,
                "Remove Publisher Rule",
                theme.palette.text,
                true,
                None,
            ) {
                background.send(UiCommand::DeleteAppRule {
                    id: existing.id.clone(),
                });
                close = true;
            }
        }
    }

    ui.separator();
    if group.is_disabled {
        if menu_item_btn(
            ui,
            theme,
            "Unblock publisher launches",
            theme.palette.success,
            true,
            Some("Allow apps signed by this publisher to launch again"),
        ) {
            background.send(UiCommand::EnablePublisher {
                publisher: group.label.clone(),
            });
            state.armed_pub_action = None;
            close = true;
        }
    } else {
        let armed = state.armed_pub_action.as_deref() == Some(group.key.as_str());
        if menu_item_btn(
            ui,
            theme,
            if armed {
                "Confirm Block Publisher?"
            } else {
                "Block publisher launches"
            },
            theme.palette.danger,
            true,
            Some("Click twice to block apps signed by this publisher from launching"),
        ) {
            if armed {
                background.send(UiCommand::DisablePublisher {
                    publisher: group.label.clone(),
                });
                state.armed_pub_action = None;
                close = true;
            } else {
                state.armed_pub_action = Some(group.key.clone());
            }
        }
    }

    close
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ipc::IntegrityLevel;

    fn proc_rec(pid: u32, path: &str, publisher: Option<&str>, end_ms: Option<i64>) -> ProcessRecord {
        ProcessRecord {
            pid,
            parent_pid: 4,
            image_path: path.to_string(),
            command_line: String::new(),
            working_directory: String::new(),
            start_time_ms: 1_000 + i64::from(pid),
            end_time_ms: end_ms,
            exit_code: end_ms.map(|_| 0),
            user: String::new(),
            session_id: 1,
            integrity: IntegrityLevel::Medium,
            signature: if publisher.is_some() {
                SignatureStatus::Verified
            } else {
                SignatureStatus::Unsigned
            },
            publisher: publisher.map(str::to_string),
        }
    }

    #[test]
    fn filters_legacy_truncated_and_non_exe_rows_and_orders_alphabetically() {
        let live = vec![
            proc_rec(10, r"C:\Apps\Zebra.exe", Some("Zeta Corp"), None),
            proc_rec(11, r"C:\Apps\Alpha.exe", Some("Acme Inc"), None),
            proc_rec(12, r"C:\Apps\Alpha.exe", Some("Acme Inc"), None),
            proc_rec(13, r"C:\Tools\helper.exe", None, None),
        ];
        let hist = vec![
            proc_rec(20, r"C:\Apps\OldApp.exe", Some("Acme Inc"), Some(2_000)),
            proc_rec(21, r"Device\HarddiskVolume3\Windows\System32\conhos", None, Some(2_000)),
            proc_rec(22, "", None, Some(2_000)),
            proc_rec(23, r"C:\Apps\script.bat", None, Some(2_000)),
        ];
        let mut rules = RuleSet::new_empty();
        rules.rules.push(AppRule {
            id: "r1".to_string(),
            app_path: r"C:\Apps\BlockedOnly.exe".to_string(),
            publisher: Some("Beta LLC".to_string()),
            mode: FirewallMode::BlockInternet,
            blocked: Vec::new(),
            enabled: true,
            match_publisher: false,
        });
        let auto_rules = vec![AutoRule {
            id: "ar1".to_string(),
            exe: "Alpha.exe".to_string(),
            priority: Some(AutoPriority::BelowNormal),
            ecoqos: true,
            enabled: true,
            ..AutoRule::default()
        }];
        let mut disabled_apps = HashSet::new();
        disabled_apps.insert("disabledonly.exe".to_string());
        let events = vec![EventPin {
            timestamp_ms: 1_500,
            kind: EventKind::MicrophoneAccess,
            subject: "Alpha.exe".to_string(),
            detail: "Alpha.exe (PID 11) accessed mic".to_string(),
        }];

        let groups = build_publisher_groups(
            &live,
            &hist,
            &[],
            &events,
            &rules,
            &auto_rules,
            &disabled_apps,
            &HashSet::new(),
            &HashMap::new(),
            "",
            AppsRunFilter::All,
            AppsActivityFilter::All,
            false,
        );

        let pub_names: Vec<&str> = groups.iter().map(|g| g.label.as_str()).collect();
        assert_eq!(pub_names, vec!["Acme Inc", "Beta LLC", "Zeta Corp", "Unsigned"]);

        let acme_apps: Vec<&str> = groups[0].apps.iter().map(|a| a.exe_name.as_str()).collect();
        assert_eq!(acme_apps, vec!["Alpha.exe", "OldApp.exe"]);
        assert_eq!(groups[0].apps[0].running_count, 2);
        assert!(groups[0].apps[0].activities.mic);
        assert!(groups[0].apps[0].auto_rule_summary.is_some());
        assert!(groups[0].apps[1].is_exited);

        assert_eq!(groups[1].apps[0].fw_mode, Some(FirewallMode::BlockInternet));
        assert!(groups[1].apps[0].rule_only);

        let unsigned_apps: Vec<&str> = groups[3].apps.iter().map(|a| a.exe_name.as_str()).collect();
        assert_eq!(unsigned_apps, vec!["disabledonly.exe", "helper.exe"]);
        assert!(groups[3].apps[0].is_disabled);
    }

    #[test]
    fn activity_and_disabled_filters_narrow_directory() {
        let live = vec![
            proc_rec(1, r"C:\Apps\Cam.exe", Some("Acme"), None),
            proc_rec(2, r"C:\Apps\Plain.exe", Some("Acme"), None),
        ];
        let events = vec![EventPin {
            timestamp_ms: 1_000,
            kind: EventKind::WebcamAccess,
            subject: "Cam.exe".to_string(),
            detail: "Cam.exe (PID 1) camera".to_string(),
        }];
        let mut disabled_apps = HashSet::new();
        disabled_apps.insert("plain.exe".to_string());

        let cam_only = build_publisher_groups(
            &live,
            &[],
            &[],
            &events,
            &RuleSet::new_empty(),
            &[],
            &disabled_apps,
            &HashSet::new(),
            &HashMap::new(),
            "",
            AppsRunFilter::Running,
            AppsActivityFilter::Camera,
            false,
        );
        assert_eq!(cam_only.len(), 1);
        assert_eq!(cam_only[0].apps.len(), 1);
        assert_eq!(cam_only[0].apps[0].exe_name, "Cam.exe");

        let dis_only = build_publisher_groups(
            &live,
            &[],
            &[],
            &events,
            &RuleSet::new_empty(),
            &[],
            &disabled_apps,
            &HashSet::new(),
            &HashMap::new(),
            "",
            AppsRunFilter::All,
            AppsActivityFilter::All,
            true,
        );
        assert_eq!(dis_only.len(), 1);
        assert_eq!(dis_only[0].apps.len(), 1);
        assert_eq!(dis_only[0].apps[0].exe_name, "Plain.exe");
    }
}
