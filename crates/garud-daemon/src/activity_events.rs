//! Activity monitor emitting Events timeline pins for:
//! - unsigned / unknown app launches (`EventKind::UnsignedLaunch`),
//! - grouped normal app launches (`EventKind::AppLaunchSummary`),
//! - sustained >=85% CPU/RAM/GPU or Disk/Network throughput spikes (`EventKind::ResourceSpike`),
//! - new non-loopback outbound connections (`EventKind::NewConnection`),
//! - sustained critical temperatures (`EventKind::CriticalTemp`),
//! - firewall rule hits (`EventKind::FirewallBlock`).

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use core_ipc::{
    is_protected_process, EventKind, EventPin, PeakTask, ProcessSample, SignatureStatus,
    TelemetryFrame,
};

use crate::alerts;
use crate::events::record_event;
use crate::service::Shared;
use crate::winapi::process::{file_name, image_path};

const LAUNCH_BUCKET_MS: i64 = 30_000;
const SPIKE_COOLDOWN_MS: i64 = 30_000;
pub const UNSIGNED_COOLDOWN_MS: i64 = 120_000;
const MAX_UNSIGNED_COOLDOWN_KEYS: usize = 4096;
const CONN_COOLDOWN_MS: i64 = 60_000;
const MAX_CONN_SEEN: usize = 4096;
const TEMP_STREAK_REQUIRED: u32 = 3;
const TEMP_COOLDOWN_MS: i64 = 120_000;

const DISK_SPIKE_BPS: u64 = 150 * 1_000_000; // 150 MB/s
const NET_SPIKE_BPS: u64 = 100 * 1_000_000 / 8; // 100 Mbps

/// Normalizes the `UnsignedLaunch` cooldown key across `etw_listener` and
/// `activity_events`.
///
/// Key policy: case-insensitive full executable path (trimming whitespace,
/// converting `/` to `\`, and stripping an extended-length `\\?\` prefix) when
/// a full path is available; otherwise falls back to the lowercase exe basename.
pub fn normalize_unsigned_key(name: &str, path: &str) -> String {
    let trimmed_path = path.trim();
    if !trimmed_path.is_empty() && (trimmed_path.contains('\\') || trimmed_path.contains('/')) {
        let slashed = trimmed_path.replace('/', "\\");
        let stripped = slashed.strip_prefix(r"\\?\").unwrap_or(&slashed);
        stripped.to_ascii_lowercase()
    } else {
        name.trim().to_ascii_lowercase()
    }
}

/// Claims the shared `UnsignedLaunch` cooldown slot for `(name, path)` so
/// `etw_listener` and `activity_events` never emit duplicate alerts within
/// [`UNSIGNED_COOLDOWN_MS`].
pub fn try_claim_unsigned_alert(shared: &Shared, name: &str, path: &str, now_ms: i64) -> bool {
    let key = normalize_unsigned_key(name, path);
    if key.is_empty() {
        return false;
    }
    let Ok(mut map) = shared.unsigned_last_ms.lock() else {
        return false;
    };
    let cooled = map
        .get(&key)
        .is_none_or(|prev| now_ms.saturating_sub(*prev) >= UNSIGNED_COOLDOWN_MS);
    if !cooled {
        return false;
    }
    if map.len() >= MAX_UNSIGNED_COOLDOWN_KEYS {
        map.retain(|_, ts| now_ms.saturating_sub(*ts) < UNSIGNED_COOLDOWN_MS);
    }
    map.insert(key, now_ms);
    true
}

/// Normalizes a valid local DOS `.exe` path for persistent `seen_apps` tracking.
/// Rejects empty strings, bare names without a directory, truncated `\Device\...`
/// paths, and non-`.exe` files.
pub fn normalize_seen_exe_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slashed = trimmed.replace('/', "\\");
    let stripped = slashed.strip_prefix(r"\\?\").unwrap_or(&slashed);
    let lower = stripped.to_ascii_lowercase();
    if lower.starts_with(r"device\") || lower.starts_with(r"\device\") {
        return None;
    }
    let bytes = lower.as_bytes();
    let is_dos_drive = bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
    if !is_dos_drive {
        return None;
    }
    let base = file_name(&lower);
    if !base.ends_with(".exe") || base.len() <= 4 {
        return None;
    }
    Some(lower)
}

/// Unconditionally stamps the shared `UnsignedLaunch` cooldown map for
/// `(name, path)` so emitting `AppUpdated` suppresses a duplicate unsigned event
/// on the same launch.
pub fn stamp_unsigned_cooldown(shared: &Shared, name: &str, path: &str, now_ms: i64) {
    let key = normalize_unsigned_key(name, path);
    if key.is_empty() {
        return;
    }
    if let Ok(mut map) = shared.unsigned_last_ms.lock() {
        if map.len() >= MAX_UNSIGNED_COOLDOWN_KEYS {
            map.retain(|_, ts| now_ms.saturating_sub(*ts) < UNSIGNED_COOLDOWN_MS);
        }
        map.insert(key, now_ms);
    }
}

/// Evaluates `AppVersionTracker` across both `etw_listener` and
/// `activity_events`. When `AppUpdated` fires, immediately stamps the shared
/// `UnsignedLaunch` cooldown map and returns `true` so callers suppress a
/// duplicate `UnsignedLaunch` on the same launch.
pub fn check_app_version_update(
    shared: &Shared,
    path: &str,
    name: &str,
    publisher: Option<&str>,
    now_ms: i64,
) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let size = meta.len();
    let modified_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    let needs = shared
        .version_tracker
        .lock()
        .map(|vt| vt.needs_recheck(path, size, modified_ms))
        .unwrap_or(false);
    if !needs {
        return false;
    }
    let ver = crate::winapi::pe::read_version_info(path)
        .map(|v| {
            if !v.file_version.trim().is_empty() {
                v.file_version
            } else {
                v.product_version
            }
        })
        .unwrap_or_default();
    let sha = shared.sha256_cache.hash_file_cached(path, size, modified_ms);
    let pin_opt = shared
        .version_tracker
        .lock()
        .ok()
        .and_then(|mut vt| vt.observe(path, name, size, modified_ms, ver, sha, now_ms));
    if let Some(pin) = pin_opt {
        // Suppress duplicate UnsignedLaunch for this exact updated launch.
        stamp_unsigned_cooldown(shared, name, path, now_ms);
        if alerts::should_alert_for(shared, pin.kind, name, path, publisher) {
            record_event(shared, &pin, None, Some(path));
        }
        return true;
    }
    false
}

/// Emits `EventKind::NewAppLaunched` ONCE when a valid local DOS `.exe` path is
/// seen for the very first time (persisted in SQLite `seen_apps`).
pub fn record_new_app_if_first_seen(
    shared: &Shared,
    path: &str,
    name: &str,
    signature: SignatureStatus,
    publisher: Option<&str>,
    pid: u32,
    now_ms: i64,
) -> bool {
    let Some(key) = normalize_seen_exe_path(path) else {
        return false;
    };
    {
        let Ok(mut seen) = shared.seen_apps.lock() else {
            return false;
        };
        if !seen.insert(key.clone()) {
            return false;
        }
    }
    let inserted = shared
        .store
        .lock()
        .ok()
        .and_then(|store| store.mark_app_seen(&key, now_ms).ok())
        .unwrap_or(false);
    if !inserted {
        return false;
    }
    let is_unsigned = signature == SignatureStatus::Unsigned;
    if is_unsigned {
        // Avoid emitting a duplicate UnsignedLaunch row for this same first launch.
        stamp_unsigned_cooldown(shared, name, path, now_ms);
    }
    if alerts::should_alert_for(shared, EventKind::NewAppLaunched, name, path, publisher) {
        let detail = if is_unsigned {
            format!("First run of unsigned app {name} (PID {pid})")
        } else {
            format!("First run of {name} (PID {pid})")
        };
        let pin = EventPin {
            timestamp_ms: now_ms,
            kind: EventKind::NewAppLaunched,
            subject: name.to_string(),
            detail,
        };
        record_event(shared, &pin, None, Some(path));
    }
    true
}

#[derive(Default)]
pub struct ActivityTracker {
    seeded: bool,
    known_pids: HashSet<u32>,
    launch_bucket_start_ms: i64,
    pending_launches: Vec<String>,
    cpu_high_streak: u32,
    mem_high_streak: u32,
    gpu_high_streak: u32,
    last_spike_ms: [i64; 5],
    conn_tracker: ConnectionTracker,
    temp_tracker: CriticalTempTracker,
    service_tracker: ServiceChangeTracker,
}

const SERVICE_SCAN_INTERVAL_MS: i64 = 10_000;

/// Detects newly installed or removed Windows services and drivers locally
/// via SCM (`SERVICE_WIN32 | SERVICE_DRIVER`).
#[derive(Default)]
pub struct ServiceChangeTracker {
    seeded: bool,
    last_scan_ms: i64,
    known: HashMap<String, (String, bool)>,
}

impl ServiceChangeTracker {
    /// Diffs `current` `(service_name, display_name, is_driver)` against the
    /// previous snapshot. The first snapshot is a silent baseline.
    pub fn observe(
        &mut self,
        current: &[(String, String, bool)],
        now_ms: i64,
    ) -> Vec<EventPin> {
        let mut next: HashMap<String, (String, bool)> = HashMap::with_capacity(current.len());
        for (svc_name, display_name, is_driver) in current {
            let key = svc_name.to_ascii_lowercase();
            let label = if display_name.trim().is_empty() {
                svc_name.clone()
            } else {
                display_name.clone()
            };
            next.insert(key, (label, *is_driver));
        }

        if !self.seeded {
            self.seeded = true;
            self.known = next;
            return Vec::new();
        }

        let mut out = Vec::new();
        for (key, (label, is_driver)) in &next {
            if !self.known.contains_key(key) {
                let kind_word = if *is_driver { "driver" } else { "service" };
                out.push(EventPin {
                    timestamp_ms: now_ms,
                    kind: EventKind::DriverServiceChange,
                    subject: label.clone(),
                    detail: format!("Installed {kind_word} {label} ({key})"),
                });
            }
        }
        for (key, (label, is_driver)) in &self.known {
            if !next.contains_key(key) {
                let kind_word = if *is_driver { "driver" } else { "service" };
                out.push(EventPin {
                    timestamp_ms: now_ms,
                    kind: EventKind::DriverServiceChange,
                    subject: label.clone(),
                    detail: format!("Removed {kind_word} {label} ({key})"),
                });
            }
        }
        self.known = next;
        out
    }
}

const MAX_VERSION_CACHE: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    size: u64,
    modified_ms: i64,
    version: String,
    sha256: Option<String>,
}

/// Detects `EventKind::AppUpdated` when a previously observed executable changes
/// `(size, modified_ms)` AND either its PE `file_version` or cached SHA-256 differs.
#[derive(Default)]
pub struct AppVersionTracker {
    entries: HashMap<String, FileFingerprint>,
}

impl AppVersionTracker {
    pub fn observe(
        &mut self,
        path: &str,
        exe_name: &str,
        size: u64,
        modified_ms: i64,
        version: String,
        sha256: Option<String>,
        now_ms: i64,
    ) -> Option<EventPin> {
        let key = path.to_ascii_lowercase();
        if let Some(prev) = self.entries.get(&key) {
            if prev.size == size && prev.modified_ms == modified_ms {
                return None;
            }
            let version_changed = prev.version != version;
            let hash_changed = match (&prev.sha256, &sha256) {
                (Some(a), Some(b)) => a != b,
                _ => false,
            };
            let pin = if version_changed || hash_changed {
                let detail = if version_changed && (!prev.version.is_empty() || !version.is_empty())
                {
                    let old_v = if prev.version.is_empty() { "unknown" } else { prev.version.as_str() };
                    let new_v = if version.is_empty() { "unknown" } else { version.as_str() };
                    format!("{exe_name} updated ({old_v} -> {new_v})")
                } else {
                    let old_h = prev.sha256.as_deref().map(|h| &h[..h.len().min(8)]).unwrap_or("?");
                    let new_h = sha256.as_deref().map(|h| &h[..h.len().min(8)]).unwrap_or("?");
                    format!("{exe_name} binary updated (SHA-256 {old_h} -> {new_h})")
                };
                Some(EventPin {
                    timestamp_ms: now_ms,
                    kind: EventKind::AppUpdated,
                    subject: exe_name.to_string(),
                    detail,
                })
            } else {
                None
            };
            self.entries.insert(
                key,
                FileFingerprint {
                    size,
                    modified_ms,
                    version,
                    sha256,
                },
            );
            return pin;
        }
        if self.entries.len() >= MAX_VERSION_CACHE {
            self.entries.clear();
        }
        self.entries.insert(
            key,
            FileFingerprint {
                size,
                modified_ms,
                version,
                sha256,
            },
        );
        None
    }

    fn needs_recheck(&self, path: &str, size: u64, modified_ms: i64) -> bool {
        let key = path.to_ascii_lowercase();
        match self.entries.get(&key) {
            None => true,
            Some(prev) => prev.size != size || prev.modified_ms != modified_ms,
        }
    }
}

impl ActivityTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs once per heavy (1s/2s) tick to evaluate resource spikes, new apps,
    /// new remote connections, and sustained critical temperatures.
    /// Firewall rule events (`EventKind::FirewallBlock`) are emitted directly by the
    /// WFP rule management path in `firewall.rs`.
    pub fn observe_heavy_tick(
        &mut self,
        shared: &Shared,
        frame: &TelemetryFrame,
        samples: &[ProcessSample],
        now_ms: i64,
    ) {
        self.observe_processes(shared, samples, now_ms);
        self.observe_spikes(shared, frame, now_ms);
        self.observe_temps(shared, frame, now_ms);
        self.observe_connections(shared, samples, now_ms);
        self.observe_services(shared, now_ms);
    }

    fn observe_services(&mut self, shared: &Shared, now_ms: i64) {
        if self.service_tracker.seeded
            && now_ms.saturating_sub(self.service_tracker.last_scan_ms) < SERVICE_SCAN_INTERVAL_MS
        {
            return;
        }
        self.service_tracker.last_scan_ms = now_ms;
        let Ok(list) = crate::winapi::services_map::list_services_and_drivers() else {
            return;
        };
        for pin in self.service_tracker.observe(&list, now_ms) {
            if alerts::should_alert(shared, pin.kind, &pin.subject) {
                record_event(shared, &pin, None, None);
            }
        }
    }

    fn observe_temps(&mut self, shared: &Shared, frame: &TelemetryFrame, now_ms: i64) {
        let prefs = alerts::current_prefs(shared);
        if !prefs.enabled || !prefs.critical_temp {
            return;
        }
        let pins = self
            .temp_tracker
            .observe(frame, prefs.cpu_gpu_temp_c, prefs.disk_temp_c, now_ms);
        for pin in pins {
            if alerts::should_alert(shared, pin.kind, &pin.subject) {
                record_event(shared, &pin, None, None);
            }
        }
    }

    fn observe_connections(&mut self, shared: &Shared, samples: &[ProcessSample], now_ms: i64) {
        if !alerts::current_prefs(shared).new_connection {
            return;
        }
        let sockets = crate::winapi::sockets::list_raw_sockets();
        let name_by_pid: HashMap<u32, &str> = samples
            .iter()
            .map(|s| (s.pid, s.name.as_str()))
            .collect();
        let mut candidates: Vec<(u32, String, u16, String, String)> = Vec::new();
        for sock in sockets {
            if sock.pid == 0 || sock.remote_port == 0 || sock.remote_address.is_empty() {
                continue;
            }
            if !is_notable_remote(&sock.remote_address) {
                continue;
            }
            let path = image_path(sock.pid).unwrap_or_default();
            if !path.is_empty() && is_protected_process(&path) {
                continue;
            }
            let exe = if !path.is_empty() {
                file_name(&path).to_string()
            } else {
                name_by_pid
                    .get(&sock.pid)
                    .copied()
                    .unwrap_or("unknown")
                    .to_string()
            };
            candidates.push((sock.pid, sock.remote_address, sock.remote_port, exe, path));
        }
        for (pin, exe_path) in self.conn_tracker.observe(&candidates, now_ms) {
            if alerts::should_alert(shared, pin.kind, &pin.subject) {
                let after = (!exe_path.is_empty()).then_some(exe_path.as_str());
                record_event(shared, &pin, None, after);
            }
        }
    }

    fn observe_processes(&mut self, shared: &Shared, samples: &[ProcessSample], now_ms: i64) {
        let mut live_pids = HashSet::with_capacity(samples.len());
        for s in samples {
            live_pids.insert(s.pid);
        }

        if !self.seeded {
            self.seeded = true;
            self.known_pids = live_pids;
            self.launch_bucket_start_ms = now_ms;
            return;
        }

        if self.launch_bucket_start_ms == 0 {
            self.launch_bucket_start_ms = now_ms;
        }

        let summary_enabled = alerts::current_prefs(shared).app_launch;

        for s in samples {
            if self.known_pids.contains(&s.pid)
                || s.pid == 0
                || s.pid == 4
                || is_protected_process(&s.name)
                || s.name.eq_ignore_ascii_case("Secure System")
                || s.name.eq_ignore_ascii_case("Memory Compression")
            {
                continue;
            }
            let Some(path) = image_path(s.pid) else {
                if summary_enabled {
                    self.pending_launches.push(s.name.clone());
                }
                continue;
            };
            if is_protected_process(&path) {
                continue;
            }

            let sig = shared.signatures.verify(&path);
            let name = {
                let n = file_name(&path);
                if n.is_empty() { s.name.as_str() } else { n }
            };
            let updated =
                check_app_version_update(shared, &path, name, sig.publisher.as_deref(), now_ms);
            let newly_seen = if !updated {
                record_new_app_if_first_seen(
                    shared,
                    &path,
                    name,
                    sig.status,
                    sig.publisher.as_deref(),
                    s.pid,
                    now_ms,
                )
            } else {
                false
            };
            match sig.status {
                SignatureStatus::Unsigned => {
                    if !updated
                        && !newly_seen
                        && alerts::should_alert_for(
                            shared,
                            EventKind::UnsignedLaunch,
                            name,
                            &path,
                            sig.publisher.as_deref(),
                        )
                        && try_claim_unsigned_alert(shared, name, &path, now_ms)
                    {
                        let pin = EventPin {
                            timestamp_ms: now_ms,
                            kind: EventKind::UnsignedLaunch,
                            subject: name.to_string(),
                            detail: format!("Started unsigned app {name} (PID {})", s.pid),
                        };
                        record_event(shared, &pin, None, Some(&path));
                    }
                }
                SignatureStatus::Invalid => {}
                SignatureStatus::Verified => {
                    if summary_enabled {
                        self.pending_launches.push(name.to_string());
                    }
                }
            }
        }

        self.known_pids = live_pids;

        if summary_enabled
            && !self.pending_launches.is_empty()
            && (now_ms - self.launch_bucket_start_ms >= LAUNCH_BUCKET_MS
                || self.pending_launches.len() >= 10)
        {
            let launches = std::mem::take(&mut self.pending_launches);
            self.launch_bucket_start_ms = now_ms;
            if let Some(pin) = build_launch_summary_pin(now_ms, &launches) {
                record_event(shared, &pin, None, None);
            }
        } else if !summary_enabled {
            self.pending_launches.clear();
        }
    }

    fn observe_spikes(&mut self, shared: &Shared, frame: &TelemetryFrame, now_ms: i64) {
        let spikes = detect_resource_spikes(
            frame,
            now_ms,
            &mut self.cpu_high_streak,
            &mut self.mem_high_streak,
            &mut self.gpu_high_streak,
            &mut self.last_spike_ms,
        );
        for pin in spikes {
            record_event(shared, &pin, None, None);
        }
    }
}

/// Returns `true` for remote IP addresses worth alerting (skips loopback,
/// unspecified, multicast, and link-local noise).
pub fn is_notable_remote(ip_text: &str) -> bool {
    let Ok(ip) = ip_text.trim().parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local())
        }
    }
}

/// Bounded `(pid, remote_ip, port)` seen-set with per-`(exe, remote_ip, port)` cooldown.
#[derive(Default)]
pub struct ConnectionTracker {
    seeded: bool,
    seen: HashSet<(u32, String, u16)>,
    last_alert_ms: HashMap<(String, String, u16), i64>,
}

impl ConnectionTracker {
    /// Observes `(pid, remote_ip, remote_port, exe_name, exe_path)` tuples.
    pub fn observe(
        &mut self,
        sockets: &[(u32, String, u16, String, String)],
        now_ms: i64,
    ) -> Vec<(EventPin, String)> {
        if !self.seeded {
            self.seeded = true;
            for (pid, ip, port, _, _) in sockets {
                if self.seen.len() < MAX_CONN_SEEN && is_notable_remote(ip) && *port != 0 {
                    self.seen.insert((*pid, ip.clone(), *port));
                }
            }
            return Vec::new();
        }
        if self.seen.len() > MAX_CONN_SEEN {
            self.seen.clear();
        }
        let mut out = Vec::new();
        for (pid, ip, port, exe, exe_path) in sockets {
            if *pid == 0 || *port == 0 || !is_notable_remote(ip) {
                continue;
            }
            let seen_key = (*pid, ip.clone(), *port);
            if !self.seen.insert(seen_key) {
                continue;
            }
            let cool_key = (exe.to_ascii_lowercase(), ip.clone(), *port);
            let cooled = self
                .last_alert_ms
                .get(&cool_key)
                .is_none_or(|prev| now_ms - *prev >= CONN_COOLDOWN_MS);
            if !cooled {
                continue;
            }
            if self.last_alert_ms.len() >= MAX_CONN_SEEN {
                self.last_alert_ms.clear();
            }
            self.last_alert_ms.insert(cool_key, now_ms);
            let pin = EventPin {
                timestamp_ms: now_ms,
                kind: EventKind::NewConnection,
                subject: exe.clone(),
                detail: format!("{exe} (PID {pid}) connected to {ip}:{port}"),
            };
            out.push((pin, exe_path.clone()));
        }
        out
    }
}

/// Sustained critical-temperature hysteresis tracker (ignores `None` temps).
#[derive(Default)]
pub struct CriticalTempTracker {
    streaks: HashMap<String, u32>,
    last_alert_ms: HashMap<String, i64>,
}

impl CriticalTempTracker {
    pub fn observe(
        &mut self,
        frame: &TelemetryFrame,
        cpu_gpu_threshold_c: f32,
        disk_threshold_c: f32,
        now_ms: i64,
    ) -> Vec<EventPin> {
        let mut out = Vec::new();
        let mut check = |sensor: &str, label: &str, temp: Option<f32>, threshold: f32| {
            let Some(val) = temp else {
                self.streaks.insert(sensor.to_string(), 0);
                return;
            };
            if val >= threshold {
                let streak = self.streaks.entry(sensor.to_string()).or_insert(0);
                *streak += 1;
                let cooled = self
                    .last_alert_ms
                    .get(sensor)
                    .is_none_or(|prev| now_ms - *prev >= TEMP_COOLDOWN_MS);
                if *streak >= TEMP_STREAK_REQUIRED && cooled {
                    self.last_alert_ms.insert(sensor.to_string(), now_ms);
                    out.push(EventPin {
                        timestamp_ms: now_ms,
                        kind: EventKind::CriticalTemp,
                        subject: label.to_string(),
                        detail: format!(
                            "{label} temperature stayed high at {val:.0} °C (limit {threshold:.0} °C)"
                        ),
                    });
                }
            } else {
                self.streaks.insert(sensor.to_string(), 0);
            }
        };

        check("cpu", "CPU", frame.cpu.package_temp_c, cpu_gpu_threshold_c);
        if frame.gpu.adapters.is_empty() {
            check("gpu", "GPU", frame.gpu.temp_c, cpu_gpu_threshold_c);
        } else {
            for adapter in &frame.gpu.adapters {
                let key = format!("gpu:{}", adapter.index);
                let label = if adapter.name.trim().is_empty() {
                    format!("GPU {}", adapter.index)
                } else {
                    adapter.name.clone()
                };
                check(&key, &label, adapter.temp_c, cpu_gpu_threshold_c);
            }
        }
        check("disk", "Disk", frame.disk.temp_c, disk_threshold_c);
        out
    }
}

/// Evaluates sustained >=85% resource pressure and Disk/Net spikes for `frame`.
pub fn detect_resource_spikes(
    frame: &TelemetryFrame,
    now_ms: i64,
    cpu_streak: &mut u32,
    mem_streak: &mut u32,
    gpu_streak: &mut u32,
    last_spike_ms: &mut [i64; 5],
) -> Vec<EventPin> {
    let mut out = Vec::new();

    if frame.cpu.usage_percent >= 85.0 {
        *cpu_streak += 1;
        if *cpu_streak >= 2 && now_ms - last_spike_ms[0] >= SPIKE_COOLDOWN_MS {
            last_spike_ms[0] = now_ms;
            let (subject, detail) = format_pct_spike(
                &frame.peaks.cpu,
                "CPU",
                "peaked CPU at",
                frame.cpu.usage_percent,
            );
            out.push(EventPin {
                timestamp_ms: now_ms,
                kind: EventKind::ResourceSpike,
                subject,
                detail,
            });
        }
    } else {
        *cpu_streak = 0;
    }

    let ram_pct = if frame.memory.ram_total_bytes > 0 {
        (frame.memory.ram_used_bytes as f64 / frame.memory.ram_total_bytes as f64 * 100.0) as f32
    } else {
        0.0
    };
    if ram_pct >= 85.0 {
        *mem_streak += 1;
        if *mem_streak >= 2 && now_ms - last_spike_ms[1] >= SPIKE_COOLDOWN_MS {
            last_spike_ms[1] = now_ms;
            let (subject, detail) = format_pct_spike(
                &frame.peaks.memory,
                "Memory",
                "pushed Memory to",
                ram_pct,
            );
            out.push(EventPin {
                timestamp_ms: now_ms,
                kind: EventKind::ResourceSpike,
                subject,
                detail,
            });
        }
    } else {
        *mem_streak = 0;
    }

    if frame.gpu.usage_percent >= 85.0 {
        *gpu_streak += 1;
        if *gpu_streak >= 2 && now_ms - last_spike_ms[2] >= SPIKE_COOLDOWN_MS {
            last_spike_ms[2] = now_ms;
            let (subject, detail) = format_pct_spike(
                &frame.peaks.gpu,
                "GPU",
                "peaked GPU at",
                frame.gpu.usage_percent,
            );
            out.push(EventPin {
                timestamp_ms: now_ms,
                kind: EventKind::ResourceSpike,
                subject,
                detail,
            });
        }
    } else {
        *gpu_streak = 0;
    }

    let disk_bps = frame
        .disk
        .read_bytes_per_sec
        .saturating_add(frame.disk.write_bytes_per_sec);
    if disk_bps >= DISK_SPIKE_BPS && now_ms - last_spike_ms[3] >= SPIKE_COOLDOWN_MS {
        last_spike_ms[3] = now_ms;
        let mbps = disk_bps as f64 / 1_000_000.0;
        let subject = frame
            .peaks
            .disk
            .first()
            .map(|t| t.name.clone())
            .unwrap_or_else(|| "Disk".to_string());
        let detail = if let Some(top) = frame.peaks.disk.first() {
            format!("{} spiked Disk at {mbps:.0} MB/s", top.name)
        } else {
            format!("Disk throughput spiked at {mbps:.0} MB/s")
        };
        out.push(EventPin {
            timestamp_ms: now_ms,
            kind: EventKind::ResourceSpike,
            subject,
            detail,
        });
    }

    let net_bps = frame
        .network
        .down_bytes_per_sec
        .saturating_add(frame.network.up_bytes_per_sec);
    if net_bps >= NET_SPIKE_BPS && now_ms - last_spike_ms[4] >= SPIKE_COOLDOWN_MS {
        last_spike_ms[4] = now_ms;
        let mbps = net_bps as f64 * 8.0 / 1_000_000.0;
        let subject = frame
            .peaks
            .net
            .first()
            .map(|t| t.name.clone())
            .unwrap_or_else(|| "Network".to_string());
        let detail = if let Some(top) = frame.peaks.net.first() {
            format!("{} spiked Network at {mbps:.0} Mbps", top.name)
        } else {
            format!("Network throughput spiked at {mbps:.0} Mbps")
        };
        out.push(EventPin {
            timestamp_ms: now_ms,
            kind: EventKind::ResourceSpike,
            subject,
            detail,
        });
    }

    out
}

fn format_pct_spike(
    peaks: &[PeakTask],
    fallback_subject: &str,
    verb: &str,
    pct: f32,
) -> (String, String) {
    if let Some(top) = peaks.first() {
        (top.name.clone(), format!("{} {verb} {pct:.0}%", top.name))
    } else {
        (
            fallback_subject.to_string(),
            format!("{fallback_subject} sustained at {pct:.0}%"),
        )
    }
}

/// Formats a grouped app-launch bucket into one concise `AppLaunchSummary` pin.
/// Counts total launch instances separately from unique executable names so
/// `+N more` always matches the listed unique apps.
pub fn build_launch_summary_pin(now_ms: i64, launches: &[String]) -> Option<EventPin> {
    if launches.is_empty() {
        return None;
    }
    let mut unique: Vec<&str> = Vec::new();
    for name in launches {
        if !unique.iter().any(|u| u.eq_ignore_ascii_case(name)) {
            unique.push(name.as_str());
        }
    }
    let total = launches.len();
    let uniq = unique.len();
    let preview: Vec<&str> = unique.iter().copied().take(3).collect();
    let extra = uniq.saturating_sub(preview.len());
    let list_text = if extra > 0 {
        format!("{} +{extra} more", preview.join(", "))
    } else {
        preview.join(", ")
    };
    let app_word = if uniq == 1 { "app" } else { "apps" };
    let launch_word = if total == 1 { "launch" } else { "launches" };
    let subject = if total == 1 {
        unique[0].to_string()
    } else {
        format!("{uniq} {app_word}")
    };
    Some(EventPin {
        timestamp_ms: now_ms,
        kind: EventKind::AppLaunchSummary,
        subject,
        detail: format!("{total} {launch_word} · {uniq} {app_word} ({list_text})"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ipc::{CpuSample, MemorySample, PeakTasks};

    #[test]
    fn sustained_cpu_spike_names_top_process_after_two_ticks() {
        let mut frame = TelemetryFrame {
            cpu: CpuSample {
                usage_percent: 89.4,
                package_temp_c: None,
                per_core_percent: Vec::new(),
            },
            memory: MemorySample {
                ram_used_bytes: 4_000,
                ram_total_bytes: 16_000,
                ..MemorySample::default()
            },
            peaks: PeakTasks {
                cpu: vec![PeakTask {
                    pid: 42,
                    start_time_ms: 100,
                    name: "rustc.exe".to_string(),
                    value: 64.0,
                }],
                ..PeakTasks::default()
            },
            ..TelemetryFrame::default()
        };

        let mut c = 0;
        let mut m = 0;
        let mut g = 0;
        let mut cool = [0; 5];

        // First tick does not fire yet (needs sustained >= 2 ticks).
        assert!(detect_resource_spikes(&frame, 50_000, &mut c, &mut m, &mut g, &mut cool).is_empty());
        // Second consecutive tick >= 85% fires with peak process name.
        frame.timestamp_ms = 51_000;
        let pins = detect_resource_spikes(&frame, 51_000, &mut c, &mut m, &mut g, &mut cool);
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].kind, EventKind::ResourceSpike);
        assert_eq!(pins[0].subject, "rustc.exe");
        assert!(pins[0].detail.contains("rustc.exe peaked CPU at 89%"));
    }

    #[test]
    fn launch_summary_groups_counts_and_unique_names() {
        // 5 launches across 4 unique names -> +1 more.
        let names = vec![
            "cargo.exe".to_string(),
            "rustc.exe".to_string(),
            "rustc.exe".to_string(),
            "git.exe".to_string(),
            "node.exe".to_string(),
        ];
        let pin = build_launch_summary_pin(99_000, &names).expect("pin");
        assert_eq!(pin.kind, EventKind::AppLaunchSummary);
        assert_eq!(pin.subject, "4 apps");
        assert_eq!(
            pin.detail,
            "5 launches · 4 apps (cargo.exe, rustc.exe, git.exe +1 more)"
        );

        // 13 launches across 3 unique names -> no "+N more".
        let mut dup = Vec::new();
        dup.extend(std::iter::repeat_n("git.exe".to_string(), 8));
        dup.extend(std::iter::repeat_n("conhost.exe".to_string(), 3));
        dup.extend(std::iter::repeat_n("brave.exe".to_string(), 2));
        let pin_dup = build_launch_summary_pin(100_000, &dup).expect("pin_dup");
        assert_eq!(pin_dup.subject, "3 apps");
        assert_eq!(
            pin_dup.detail,
            "13 launches · 3 apps (git.exe, conhost.exe, brave.exe)"
        );

        // 8 launches across 6 unique names -> +3 more.
        let six = vec![
            "brave.exe",
            "conhost.exe",
            "OpenConsole.exe",
            "git.exe",
            "node.exe",
            "cmd.exe",
            "brave.exe",
            "git.exe",
        ]
        .into_iter()
        .map(str::to_string)
        .collect::<Vec<_>>();
        let pin_six = build_launch_summary_pin(101_000, &six).expect("pin_six");
        assert_eq!(pin_six.subject, "6 apps");
        assert_eq!(
            pin_six.detail,
            "8 launches · 6 apps (brave.exe, conhost.exe, OpenConsole.exe +3 more)"
        );

        // Single launch names the exe directly in subject so UI resolves its icon.
        let one = build_launch_summary_pin(102_000, &["notepad.exe".to_string()]).expect("one");
        assert_eq!(one.subject, "notepad.exe");
        assert_eq!(one.detail, "1 launch · 1 app (notepad.exe)");
    }

    #[test]
    fn unsigned_cooldown_key_normalizes_paths_and_dedupes() {
        let k1 = normalize_unsigned_key("garud-ui.exe", r"C:\Apps\garud-ui.exe");
        let k2 = normalize_unsigned_key("GARUD-UI.EXE", r"\\?\c:/apps/garud-ui.exe");
        assert_eq!(k1, k2);
        assert_eq!(
            normalize_unsigned_key("Tool.EXE", ""),
            "tool.exe"
        );
    }

    #[test]
    fn connection_tracker_filters_loopback_seeds_and_cools_down() {
        let mut tracker = ConnectionTracker::default();
        // Initial seed suppresses existing sockets.
        let seed = vec![(
            10,
            "1.1.1.1".to_string(),
            443,
            "curl.exe".to_string(),
            r"C:\Apps\curl.exe".to_string(),
        )];
        assert!(tracker.observe(&seed, 1_000).is_empty());

        // Loopback/unspecified/noise ignored.
        let noise = vec![
            (11, "127.0.0.1".to_string(), 8080, "app.exe".to_string(), String::new()),
            (11, "::1".to_string(), 8080, "app.exe".to_string(), String::new()),
            (11, "0.0.0.0".to_string(), 443, "app.exe".to_string(), String::new()),
        ];
        assert!(tracker.observe(&noise, 2_000).is_empty());

        // New notable connection emits once.
        let next = vec![(
            20,
            "8.8.8.8".to_string(),
            443,
            "curl.exe".to_string(),
            r"C:\Apps\curl.exe".to_string(),
        )];
        let emitted = tracker.observe(&next, 3_000);
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].0.kind, EventKind::NewConnection);
        assert!(emitted[0].0.detail.contains("PID 20"));
        assert!(emitted[0].0.detail.contains("8.8.8.8:443"));
        assert_eq!(emitted[0].1, r"C:\Apps\curl.exe");

        // Same exe+endpoint from another PID within cooldown is suppressed.
        let dup = vec![(
            21,
            "8.8.8.8".to_string(),
            443,
            "CURL.EXE".to_string(),
            r"C:\Apps\curl.exe".to_string(),
        )];
        assert!(tracker.observe(&dup, 10_000).is_empty());
        // After cooldown, a new PID hitting the same endpoint alerts again.
        let after_cool = vec![(
            22,
            "8.8.8.8".to_string(),
            443,
            "CURL.EXE".to_string(),
            r"C:\Apps\curl.exe".to_string(),
        )];
        assert_eq!(tracker.observe(&after_cool, 70_000).len(), 1);
    }

    #[test]
    fn critical_temp_tracker_requires_streak_cools_down_and_ignores_none() {
        let mut tracker = CriticalTempTracker::default();
        let mut frame = TelemetryFrame::default();
        frame.cpu.package_temp_c = None;
        frame.disk.temp_c = Some(70.0);

        // Two hot ticks do not fire yet.
        assert!(tracker.observe(&frame, 85.0, 65.0, 1_000).is_empty());
        assert!(tracker.observe(&frame, 85.0, 65.0, 2_000).is_empty());
        // Third consecutive tick fires for Disk (CPU None is ignored).
        let pins = tracker.observe(&frame, 85.0, 65.0, 3_000);
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].kind, EventKind::CriticalTemp);
        assert_eq!(pins[0].subject, "Disk");
        // Cooldown prevents spamming on tick 4.
        assert!(tracker.observe(&frame, 85.0, 65.0, 4_000).is_empty());
    }

    #[test]
    fn app_version_tracker_emits_only_on_real_version_or_hash_change() {
        let mut tracker = AppVersionTracker::default();
        let path = r"C:\Apps\demo.exe";
        assert!(tracker
            .observe(path, "demo.exe", 1000, 100, "1.0.0".into(), Some("aaaabbbb".into()), 10)
            .is_none());
        // Same metadata -> ignored.
        assert!(tracker
            .observe(path, "demo.exe", 1000, 100, "1.0.0".into(), Some("aaaabbbb".into()), 20)
            .is_none());
        // Version change -> emits AppUpdated.
        let pin = tracker
            .observe(path, "demo.exe", 1200, 200, "1.1.0".into(), Some("ccccdddd".into()), 30)
            .expect("app updated pin");
        assert_eq!(pin.kind, EventKind::AppUpdated);
        assert!(pin.detail.contains("1.0.0 -> 1.1.0"));
        // Hash-only change -> also emits AppUpdated.
        let pin2 = tracker
            .observe(path, "demo.exe", 1250, 300, "1.1.0".into(), Some("eeeeffff".into()), 40)
            .expect("hash updated pin");
        assert_eq!(pin2.kind, EventKind::AppUpdated);
        assert!(pin2.detail.contains("SHA-256"));
    }

    #[test]
    fn normalize_seen_exe_path_and_stamp_unsigned_cooldown() {
        assert_eq!(
            normalize_seen_exe_path(r"\\?\C:/Apps/MyTool.EXE").as_deref(),
            Some(r"c:\apps\mytool.exe")
        );
        assert_eq!(normalize_seen_exe_path(""), None);
        assert_eq!(normalize_seen_exe_path("notepad.exe"), None);
        assert_eq!(normalize_seen_exe_path(r"C:\Apps\script.bat"), None);
        assert_eq!(
            normalize_seen_exe_path(r"Device\HarddiskVolume3\Windows\System32\conhos"),
            None
        );

        let path = std::env::temp_dir().join(format!("garud_seen_cool_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = crate::store::Store::open(&path).expect("open store");
        let shared = Shared::new(store);
        let exe = r"C:\Tools\demo.exe";
        // Stamping cooldown on AppUpdated suppresses UnsignedLaunch inside 120s window.
        stamp_unsigned_cooldown(&shared, "demo.exe", exe, 50_000);
        assert!(!try_claim_unsigned_alert(&shared, "demo.exe", exe, 80_000));
        assert!(try_claim_unsigned_alert(&shared, "demo.exe", exe, 175_000));
        drop(shared);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn service_change_tracker_baselines_then_reports_install_and_remove() {
        let mut tracker = ServiceChangeTracker::default();
        let initial = vec![
            ("SvcA".to_string(), "Service A".to_string(), false),
            ("Drv1".to_string(), "Driver One".to_string(), true),
        ];
        assert!(tracker.observe(&initial, 1_000).is_empty());

        let next = vec![
            ("SvcA".to_string(), "Service A".to_string(), false),
            ("Drv2".to_string(), "Driver Two".to_string(), true),
        ];
        let pins = tracker.observe(&next, 11_000);
        assert_eq!(pins.len(), 2);
        assert!(pins.iter().all(|p| p.kind == EventKind::DriverServiceChange));
        assert!(pins.iter().any(|p| p.detail.starts_with("Installed driver Driver Two")));
        assert!(pins.iter().any(|p| p.detail.starts_with("Removed driver Driver One")));
    }
}
