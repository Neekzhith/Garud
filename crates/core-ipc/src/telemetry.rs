//! Telemetry structs, one per monitor lane.
//!
//! Lane 6 (the event pin track) shares the `TelemetryFrame` timeline, so an
//! event lines up with the samples around it.

use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch, UTC.
pub type TimestampMs = i64;

/// Lane 1 — CPU load and package temperature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CpuSample {
    /// Total processor load in percent, 0.0 to 100.0.
    pub usage_percent: f32,
    /// Package temperature in degrees Celsius, when a sensor reports it.
    pub package_temp_c: Option<f32>,
    /// Per-logical-processor CPU load in percent, 0.0 to 100.0.
    #[serde(default)]
    pub per_core_percent: Vec<f32>,
}

/// Lane 2 — memory pressure.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct MemorySample {
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    /// Compressed and cached bytes held by the memory manager.
    pub compressed_cached_bytes: u64,
    /// Pagefile bytes in use.
    pub pagefile_used_bytes: u64,
}

/// Per-adapter GPU sample for single- or multi-GPU systems.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GpuAdapterSample {
    pub index: u32,
    pub luid: String,
    pub name: String,
    pub is_discrete: bool,
    pub util_pct: f32,
    pub vram_used_mb: u64,
    pub vram_total_mb: u64,
    pub temp_c: Option<f32>,
}

/// Lane 3 — GPU load, video memory, and temperature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GpuSample {
    pub usage_percent: f32,
    pub vram_used_bytes: u64,
    pub vram_total_bytes: u64,
    pub temp_c: Option<f32>,
    #[serde(default)]
    pub adapters: Vec<GpuAdapterSample>,
}

/// Lane 4 — disk throughput in bytes per second and optional drive temperature.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct DiskSample {
    pub read_bytes_per_sec: u64,
    pub write_bytes_per_sec: u64,
    /// Highest drive temperature reported by NVMe/SMART, when available.
    #[serde(default)]
    pub temp_c: Option<f32>,
}

/// Lane 5 — network throughput in bytes per second.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct NetworkSample {
    pub down_bytes_per_sec: u64,
    pub up_bytes_per_sec: u64,
}

/// Maximum UTF-8 character length allowed for a manual timeline pin note.
pub const MAX_MANUAL_PIN_NOTE_LEN: usize = 200;

/// The kind of event a lane 6 pin stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventKind {
    WebcamAccess,
    MicrophoneAccess,
    LocationAccess,
    UnsignedLaunch,
    FirewallBlock,
    HostsFileEdit,
    StartupEntryEdit,
    BrowserExtensionChange,
    ResourceSpike,
    AppLaunchSummary,
    ManualPin,
    NewConnection,
    CriticalTemp,
    AppUpdated,
    NewAppLaunched,
    DriverServiceChange,
}

/// Daemon-persisted alert preferences (`<exe_dir>\data\alerts.json`).
///
/// Controls daemon-side Win32 balloon alerts and event emission even when
/// `garud-ui` is closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertPrefs {
    pub enabled: bool,
    pub camera: bool,
    pub microphone: bool,
    pub location: bool,
    pub unsigned_launch: bool,
    pub tamper: bool,
    pub firewall_block: bool,
    pub resource_spike: bool,
    pub app_launch: bool,
    pub new_connection: bool,
    pub critical_temp: bool,
    pub app_updated: bool,
    pub new_app_launched: bool,
    pub driver_service: bool,
    /// Sustained temperature threshold (°C) for CPU and GPU sensors.
    pub cpu_gpu_temp_c: f32,
    /// Sustained temperature threshold (°C) for disk sensors.
    pub disk_temp_c: f32,
    /// Executable names or full paths excluded from alerts (case-insensitive).
    pub excluded_apps: Vec<String>,
    /// Publisher names excluded from alerts (case-insensitive).
    pub excluded_publishers: Vec<String>,
    /// Optional Unix-ms deadline until which daemon alerts are snoozed (timed DND).
    pub dnd_until_ms: Option<TimestampMs>,
}

impl Default for AlertPrefs {
    fn default() -> Self {
        Self {
            enabled: true,
            camera: true,
            microphone: true,
            location: true,
            unsigned_launch: true,
            tamper: true,
            firewall_block: true,
            resource_spike: true,
            app_launch: false,
            new_connection: false,
            critical_temp: true,
            app_updated: true,
            new_app_launched: true,
            driver_service: true,
            cpu_gpu_temp_c: 85.0,
            disk_temp_c: 65.0,
            excluded_apps: Vec::new(),
            excluded_publishers: Vec::new(),
            dnd_until_ms: None,
        }
    }
}

impl AlertPrefs {
    /// Returns `true` if `now_ms` falls inside the active timed DND window.
    pub fn is_dnd_active(&self, now_ms: TimestampMs) -> bool {
        self.dnd_until_ms.is_some_and(|until| until > now_ms)
    }

    /// Returns `true` if `publisher` matches an excluded publisher name.
    pub fn is_publisher_excluded(&self, publisher: &str) -> bool {
        let trimmed = publisher.trim();
        if trimmed.is_empty() {
            return false;
        }
        self.excluded_publishers
            .iter()
            .any(|entry| !entry.trim().is_empty() && entry.trim().eq_ignore_ascii_case(trimmed))
    }

    /// Returns `true` if `subject` matches an excluded app name or full path.
    pub fn is_app_excluded(&self, subject: &str) -> bool {
        let trimmed = subject.trim();
        if trimmed.is_empty() {
            return false;
        }
        let subj_name = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
        self.excluded_apps.iter().any(|entry| {
            let e = entry.trim();
            if e.is_empty() {
                return false;
            }
            if e.eq_ignore_ascii_case(trimmed) {
                return true;
            }
            let e_name = e.rsplit(['\\', '/']).next().unwrap_or(e);
            !e.contains(['\\', '/']) && e_name.eq_ignore_ascii_case(subj_name)
        })
    }

    /// Returns `true` when alerts are enabled for `kind`, outside DND, and not
    /// excluded by app or publisher.
    pub fn should_alert_with_publisher(
        &self,
        kind: EventKind,
        subject: &str,
        publisher: Option<&str>,
        now_ms: TimestampMs,
    ) -> bool {
        if !self.enabled
            || self.is_dnd_active(now_ms)
            || self.is_app_excluded(subject)
            || publisher.is_some_and(|p| self.is_publisher_excluded(p))
        {
            return false;
        }
        match kind {
            EventKind::WebcamAccess => self.camera,
            EventKind::MicrophoneAccess => self.microphone,
            EventKind::LocationAccess => self.location,
            EventKind::UnsignedLaunch => self.unsigned_launch,
            EventKind::HostsFileEdit
            | EventKind::StartupEntryEdit
            | EventKind::BrowserExtensionChange => self.tamper,
            EventKind::FirewallBlock => self.firewall_block,
            EventKind::ResourceSpike => self.resource_spike,
            EventKind::AppLaunchSummary => self.app_launch,
            EventKind::NewConnection => self.new_connection,
            EventKind::CriticalTemp => self.critical_temp,
            EventKind::AppUpdated => self.app_updated,
            EventKind::NewAppLaunched => self.new_app_launched,
            EventKind::DriverServiceChange => self.driver_service,
            EventKind::ManualPin => false,
        }
    }

    /// Convenience check against current wall-clock time without publisher info.
    pub fn should_alert(&self, kind: EventKind, subject: &str) -> bool {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
            .unwrap_or(0);
        self.should_alert_with_publisher(kind, subject, None, now_ms)
    }
}

/// Battery and power state, when the machine reports it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, Default)]
pub struct BatterySample {
    /// Charge level in percent, 0.0 to 100.0.
    pub percent: Option<f32>,
    /// `true` when the machine runs on mains power.
    pub on_ac_power: Option<bool>,
    pub charging: Option<bool>,
    /// Instantaneous power draw magnitude in milliwatts (from battery IOCTL / `SystemBatteryState`).
    #[serde(default)]
    pub power_draw_mw: Option<f32>,
    /// Remaining charge capacity in mWh.
    #[serde(default)]
    pub remaining_capacity_mwh: Option<u32>,
    /// Last full-charge capacity in mWh.
    #[serde(default)]
    pub full_charged_capacity_mwh: Option<u32>,
    /// Factory design capacity in mWh.
    #[serde(default)]
    pub design_capacity_mwh: Option<u32>,
    /// Reported charge cycle count.
    #[serde(default)]
    pub cycle_count: Option<u32>,
    /// Battery terminal voltage in mV.
    #[serde(default)]
    pub voltage_mv: Option<u32>,
    /// Computed wear percent (`0..=100`) when full & design capacities are known.
    #[serde(default)]
    pub wear_percent: Option<f32>,
}

/// One pin on the shared timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventPin {
    pub timestamp_ms: TimestampMs,
    pub kind: EventKind,
    /// The app or process the event belongs to.
    pub subject: String,
    /// A short human-readable description.
    pub detail: String,
}

/// One top consumer snapshot recorded for a telemetry sample (`Peak Tasks` tooltip).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeakTask {
    pub pid: u32,
    pub start_time_ms: TimestampMs,
    pub name: String,
    /// Metric value: % for CPU/GPU, bytes for Memory, bytes/sec for Disk/Net.
    pub value: f64,
}

/// Top 3–5 tasks per subsystem attached to a live or historical telemetry frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct PeakTasks {
    #[serde(default)]
    pub cpu: Vec<PeakTask>,
    #[serde(default)]
    pub memory: Vec<PeakTask>,
    #[serde(default)]
    pub disk: Vec<PeakTask>,
    #[serde(default)]
    pub net: Vec<PeakTask>,
    #[serde(default)]
    pub gpu: Vec<PeakTask>,
    #[serde(default)]
    pub gpu_adapters: Vec<Vec<PeakTask>>,
}

/// One sample of every lane at one instant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct TelemetryFrame {
    pub timestamp_ms: TimestampMs,
    pub cpu: CpuSample,
    pub memory: MemorySample,
    pub gpu: GpuSample,
    pub disk: DiskSample,
    pub network: NetworkSample,
    pub battery: BatterySample,
    /// Total active processes observed at this tick.
    #[serde(default)]
    pub process_count: u32,
    /// Pins that fall on this frame's timestamp.
    pub events: Vec<EventPin>,
    /// Top consumers per subsystem at this sample's timestamp.
    #[serde(default)]
    pub peaks: PeakTasks,
    /// Current global firewall enforcement state (`true` when rules are active).
    #[serde(default)]
    pub enforcement_enabled: bool,
    /// `true` when Left Shift startup bypass mode is active (monitor only).
    #[serde(default)]
    pub passive_bypass: bool,
    /// `true` when daemon sampling & detection are paused by user request.
    #[serde(default)]
    pub monitoring_paused: bool,
}
