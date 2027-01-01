//! Module D: privacy access monitor on `CapabilityAccessManager\ConsentStore`.
//!
//! Reads webcam, microphone, and location usage times from HKCU and HKLM,
//! turns `LastUsedTimeStart` / `LastUsedTimeStop` changes into start and stop
//! pins, and shows a rate-limited desktop alert per app.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use core_ipc::{EventKind, EventPin};

use crate::events::record_event;
use crate::service::Shared;
use crate::winapi::regwatch::{read_consent_entries, RawConsentEntry, RegKey, RegRoot};

const CONSENT_ROOT: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
/// Minimum gap between two desktop alerts for the same app.
pub const ALERT_WINDOW_MS: i64 = 60_000;

/// One ConsentStore app state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentEntry {
    pub category: String,
    pub app: String,
    pub start_ft: u64,
    pub stop_ft: u64,
}

impl ConsentEntry {
    fn active(&self) -> bool {
        self.start_ft != 0 && (self.stop_ft == 0 || self.stop_ft < self.start_ft)
    }
}

/// One start or stop event derived from a ConsentStore change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyEvent {
    pub key: String,
    pub category: String,
    pub app: String,
    pub started: bool,
    pub timestamp_ms: i64,
    pub detail: String,
}

/// Converts an app name from the registry into a readable name.
///
/// NonPackaged entries encode the path with `#` in place of `\`, for example
/// `C:#Users#alice#App#app.exe`.
pub fn app_name_from_parts(parts: &[String]) -> String {
    if parts.is_empty() {
        return String::new();
    }
    if parts[0].eq_ignore_ascii_case("NonPackaged") {
        if parts.len() == 1 {
            return String::new();
        }
        return parts[1..].join("\\").replace('#', "\\");
    }
    parts.join("\\").replace('#', "\\")
}

fn filetime_to_unix_ms(ticks: u64) -> i64 {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if ticks <= EPOCH_DIFF {
        0
    } else {
        ((ticks - EPOCH_DIFF) / 10_000) as i64
    }
}

fn category_kind(category: &str) -> EventKind {
    match category {
        "microphone" => EventKind::MicrophoneAccess,
        "location" => EventKind::LocationAccess,
        _ => EventKind::WebcamAccess,
    }
}

/// Turns raw registry entries for one hive into a keyed snapshot.
pub fn snapshot_from_entries(
    entries: &[RawConsentEntry],
    hive: &str,
) -> HashMap<String, ConsentEntry> {
    let mut snapshot = HashMap::new();
    for entry in entries {
        if entry.start_ft == 0 {
            continue;
        }
        let app = app_name_from_parts(&entry.parts);
        if app.is_empty() {
            continue;
        }
        let key = format!("{hive}|{}|{app}", entry.category);
        snapshot.insert(
            key,
            ConsentEntry {
                category: entry.category.clone(),
                app,
                start_ft: entry.start_ft,
                stop_ft: entry.stop_ft,
            },
        );
    }
    snapshot
}

/// Computes started and stopped events between two snapshots.
pub fn diff_snapshots(
    before: &HashMap<String, ConsentEntry>,
    after: &HashMap<String, ConsentEntry>,
    now_ms: i64,
) -> Vec<PrivacyEvent> {
    let mut events = Vec::new();
    for (key, state) in after {
        let prev = before.get(key);
        let active_now = state.active();
        let active_before = prev.map(ConsentEntry::active).unwrap_or(false);

        let started = match prev {
            None => {
                // Capture ongoing accesses immediately, plus brand-new subkeys
                // whose short burst already completed within the recent poll window.
                active_now || {
                    let start_ms = filetime_to_unix_ms(state.start_ft);
                    start_ms > 0 && now_ms.saturating_sub(start_ms) <= 10_000
                }
            }
            Some(previous) => {
                state.start_ft != previous.start_ft || (!active_before && active_now)
            }
        };
        if started && state.start_ft != 0 {
            let timestamp = filetime_to_unix_ms(state.start_ft);
            let timestamp_ms = if timestamp > 0 { timestamp } else { now_ms };
            events.push(PrivacyEvent {
                key: key.clone(),
                category: state.category.clone(),
                app: state.app.clone(),
                started: true,
                timestamp_ms,
                detail: format!("{} started using {}", state.app, state.category),
            });
        }

        if let Some(previous) = prev {
            if active_before && !active_now && state.stop_ft != 0 {
                let changed = previous.stop_ft != state.stop_ft || !active_now;
                if changed {
                    let timestamp = filetime_to_unix_ms(state.stop_ft);
                    let timestamp_ms = if timestamp > 0 { timestamp } else { now_ms };
                    events.push(PrivacyEvent {
                        key: key.clone(),
                        category: state.category.clone(),
                        app: state.app.clone(),
                        started: false,
                        timestamp_ms,
                        detail: format!("{} stopped using {}", state.app, state.category),
                    });
                }
            }
        }
    }
    events.sort_by(|a, b| a.timestamp_ms.cmp(&b.timestamp_ms).then(a.key.cmp(&b.key)));
    events
}

/// Deduplicates registry notifications and rate-limits desktop alerts per app.
#[derive(Debug, Default)]
pub struct AlertGate {
    seen: HashSet<String>,
    last_alert: HashMap<String, i64>,
}

impl AlertGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` when this event fingerprint has not been recorded yet.
    pub fn accept_pin(&mut self, fingerprint: &str) -> bool {
        if self.seen.contains(fingerprint) {
            return false;
        }
        if self.seen.len() > 4096 {
            self.seen.clear();
        }
        self.seen.insert(fingerprint.to_string());
        true
    }

    /// `true` when a desktop alert for `app` may be shown now.
    pub fn accept_alert(&mut self, app: &str, now_ms: i64, window_ms: i64) -> bool {
        if let Some(last) = self.last_alert.get(app) {
            if now_ms.saturating_sub(*last) < window_ms {
                return false;
            }
        }
        self.last_alert.insert(app.to_string(), now_ms);
        true
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Starts one watcher thread per registry hive that holds a ConsentStore key.
pub fn run(shared: Arc<Shared>) {
    for (hive, root) in [("HKCU", RegRoot::Hkcu), ("HKLM", RegRoot::Hklm)] {
        let shared = Arc::clone(&shared);
        let spawn = std::thread::Builder::new()
            .name(format!("privacy-{hive}"))
            .spawn(move || watch_hive(shared, hive, root));
        if let Err(err) = spawn {
            eprintln!("cannot start privacy watcher thread: {err}");
        }
    }
}

fn watch_hive(shared: Arc<Shared>, hive: &'static str, root: RegRoot) {
    let Some(key) = RegKey::open(root, CONSENT_ROOT) else {
        eprintln!("privacy watch: ConsentStore key not found in {hive}");
        return;
    };
    let mut previous = snapshot_from_entries(&read_consent_entries(root), hive);
    let mut baseline = true;
    let mut gate = AlertGate::new();
    loop {
        let _ = key.wait_change(true, 500);
        let after = snapshot_from_entries(&read_consent_entries(root), hive);
        if baseline {
            previous = after;
            baseline = false;
            continue;
        }
        if after == previous {
            continue;
        }
        let now = unix_ms();
        let events = diff_snapshots(&previous, &after, now);
        previous = after;
        for event in events {
            let fingerprint = format!(
                "{}|{}|{}|{}",
                event.key, event.started, event.timestamp_ms, event.category
            );
            if !gate.accept_pin(&fingerprint) {
                continue;
            }
            let kind = category_kind(&event.category);
            let pin = EventPin {
                timestamp_ms: event.timestamp_ms,
                kind,
                subject: event.app.clone(),
                detail: event.detail.clone(),
            };
            record_event(&shared, &pin, None, None);
            // OS desktop banners are delivered in the interactive user session
            // by `garud-tray` (Session 0 `GarudService` cannot reach Explorer's tray).
            let _ = gate.accept_alert(&event.app, now, ALERT_WINDOW_MS);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(category: &str, parts: &[&str], start_ft: u64, stop_ft: u64) -> RawConsentEntry {
        RawConsentEntry {
            category: category.to_string(),
            parts: parts.iter().map(|part| part.to_string()).collect(),
            start_ft,
            stop_ft,
        }
    }

    #[test]
    fn nonpackaged_consent_path_converts_hashes_to_backslashes() {
        assert_eq!(
            app_name_from_parts(&[
                "NonPackaged".to_string(),
                "C:#Users#alice#App#camera.exe".to_string()
            ]),
            r"C:\Users\alice\App\camera.exe"
        );
        assert_eq!(
            app_name_from_parts(&["SomePkg_8wekyb3d8bbwe".to_string(), "App".to_string()]),
            r"SomePkg_8wekyb3d8bbwe\App"
        );
        assert_eq!(app_name_from_parts(&["NonPackaged".to_string()]), "");
    }

    #[test]
    fn snapshot_diff_reports_start_and_stop_for_one_app() {
        let start_ft: u64 = 116_444_736_000_000_000 + 1_700_000_000 * 10_000_000;
        let stop_ft: u64 = 116_444_736_000_000_000 + 1_700_000_030 * 10_000_000;
        let raw_start = vec![entry(
            "webcam",
            &["NonPackaged", r"C:#Apps#cam.exe"],
            0,
            0,
        )];
        let baseline = snapshot_from_entries(&raw_start, "HKCU");
        assert!(baseline.is_empty());

        let raw_active = vec![entry(
            "webcam",
            &["NonPackaged", r"C:#Apps#cam.exe"],
            start_ft,
            0,
        )];
        let active = snapshot_from_entries(&raw_active, "HKCU");
        let started = diff_snapshots(&baseline, &active, 1);
        assert_eq!(started.len(), 1);
        assert!(started[0].started);
        assert_eq!(started[0].app, r"C:\Apps\cam.exe");
        assert_eq!(started[0].category, "webcam");
        assert_eq!(started[0].timestamp_ms, 1_700_000_000_000);

        let raw_stopped = vec![entry(
            "webcam",
            &["NonPackaged", r"C:#Apps#cam.exe"],
            start_ft,
            stop_ft,
        )];
        let stopped = snapshot_from_entries(&raw_stopped, "HKCU");
        let events = diff_snapshots(&active, &stopped, 2);
        assert_eq!(events.len(), 1);
        assert!(!events[0].started);
        assert_eq!(events[0].timestamp_ms, 1_700_000_030_000);

        // Same snapshot again must not emit duplicate pins.
        assert!(diff_snapshots(&stopped, &stopped, 3).is_empty());

        // Short 5 ms burst (e.g., location query) that starts AND stops between polls must still log.
        let burst_start = stop_ft + 60_000 * 10_000;
        let burst_stop = burst_start + 5 * 10_000;
        let burst_now_ms = filetime_to_unix_ms(burst_stop) + 250;
        let raw_burst = vec![entry(
            "location",
            &["NonPackaged", r"C:#Apps#sensor.exe"],
            burst_start,
            burst_stop,
        )];
        let burst_snap = snapshot_from_entries(&raw_burst, "HKLM");
        // Brand-new key appearing right after its 5 ms burst:
        let new_burst = diff_snapshots(&stopped, &burst_snap, burst_now_ms);
        assert_eq!(new_burst.len(), 1);
        assert!(new_burst[0].started);
        assert_eq!(new_burst[0].category, "location");

        // Existing key updating start_ft with a completed 5 ms burst:
        let burst2_start = burst_start + 30_000 * 10_000;
        let burst2_stop = burst2_start + 5 * 10_000;
        let raw_burst2 = vec![entry(
            "location",
            &["NonPackaged", r"C:#Apps#sensor.exe"],
            burst2_start,
            burst2_stop,
        )];
        let burst2_snap = snapshot_from_entries(&raw_burst2, "HKLM");
        let upd_burst = diff_snapshots(&burst_snap, &burst2_snap, filetime_to_unix_ms(burst2_stop) + 250);
        assert_eq!(upd_burst.len(), 1);
        assert!(upd_burst[0].started);
        assert_eq!(upd_burst[0].category, "location");

        // Old historical subkey appearing for the first time with already-stopped timestamp is ignored.
        let old_start = burst_start - 3_600_000 * 10_000;
        let old_stop = old_start + 5 * 10_000;
        let old_snap = snapshot_from_entries(
            &[entry("location", &["NonPackaged", r"C:#Apps#old.exe"], old_start, old_stop)],
            "HKLM",
        );
        assert!(diff_snapshots(&HashMap::new(), &old_snap, burst_now_ms).is_empty());
    }

    #[test]
    fn alert_gate_deduplicates_and_rate_limits() {
        let mut gate = AlertGate::new();
        assert!(gate.accept_pin("a|started|100"));
        assert!(!gate.accept_pin("a|started|100"));
        assert!(gate.accept_alert("app.exe", 1_000, ALERT_WINDOW_MS));
        assert!(!gate.accept_alert("app.exe", 2_000, ALERT_WINDOW_MS));
        assert!(gate.accept_alert("other.exe", 2_000, ALERT_WINDOW_MS));
        assert!(gate.accept_alert("app.exe", 1_000 + ALERT_WINDOW_MS, ALERT_WINDOW_MS));
    }
}
