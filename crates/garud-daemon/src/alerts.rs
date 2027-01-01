//! Daemon-side alert preferences persisted under `<exe_dir>\data\alerts.toml`.
//!
//! Ensures `privacy.rs` Win32 balloons and daemon event emitters honor the
//! user's toggles and excluded apps even when `garud-ui` is closed.

use std::path::{Path, PathBuf};

use core_ipc::{AlertPrefs, EventKind};

use crate::service::Shared;

/// Persisted alert prefs plus backing file path.
#[derive(Debug, Clone)]
pub struct AlertPrefsState {
    pub path: PathBuf,
    pub prefs: AlertPrefs,
}

impl Default for AlertPrefsState {
    fn default() -> Self {
        Self {
            path: PathBuf::new(),
            prefs: AlertPrefs::default(),
        }
    }
}

/// Loads `alerts.toml` from `path`, returning defaults when missing or unreadable.
pub fn load_state(path: &Path) -> AlertPrefsState {
    let prefs = std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| toml::from_str::<AlertPrefs>(&raw).ok())
        .unwrap_or_default();
    AlertPrefsState {
        path: path.to_path_buf(),
        prefs,
    }
}

/// Persists `prefs` to `path` (creates parent directory if needed).
pub fn save_prefs(path: &Path, prefs: &AlertPrefs) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create alerts directory: {err}"))?;
    }
    let text = toml::to_string_pretty(prefs)
        .map_err(|err| format!("cannot serialize alert preferences: {err}"))?;
    std::fs::write(path, format!("{text}\n"))
        .map_err(|err| format!("cannot write alerts.toml: {err}"))
}

/// Returns a snapshot of the daemon's current alert preferences.
pub fn current_prefs(shared: &Shared) -> AlertPrefs {
    shared
        .alert_prefs
        .lock()
        .map(|s| s.prefs.clone())
        .unwrap_or_default()
}

/// Returns `true` if `kind` for `subject` is enabled, outside timed DND, and not
/// excluded by app, publisher, or an active `disable_detection` auto-rule.
pub fn should_alert(shared: &Shared, kind: EventKind, subject: &str) -> bool {
    should_alert_for(shared, kind, subject, subject, None)
}

/// Full alert suppression check honoring timed DND, app exclusions, publisher
/// exclusions, and `AutoRule::disable_detection`.
pub fn should_alert_for(
    shared: &Shared,
    kind: EventKind,
    subject: &str,
    path: &str,
    publisher: Option<&str>,
) -> bool {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    let prefs_ok = shared
        .alert_prefs
        .lock()
        .map(|s| s.prefs.should_alert_with_publisher(kind, subject, publisher, now_ms))
        .unwrap_or(true);
    if !prefs_ok {
        return false;
    }
    let detection_disabled = shared
        .auto_rules
        .lock()
        .map(|state| {
            state.rules.iter().any(|rule| {
                rule.enabled
                    && rule.disable_detection
                    && core_ipc::rule_matches(rule, subject, path, publisher)
            })
        })
        .unwrap_or(false);
    !detection_disabled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_prefs_round_trip_and_suppress_by_category_and_app() {
        let dir = std::env::temp_dir().join(format!("garud_alerts_test_{}", std::process::id()));
        let path = dir.join("alerts.toml");
        let mut prefs = AlertPrefs::default();
        prefs.camera = false;
        prefs.new_connection = true;
        prefs.cpu_gpu_temp_c = 80.0;
        prefs.disk_temp_c = 60.0;
        prefs.excluded_apps = vec!["obs64.exe".to_string()];

        save_prefs(&path, &prefs).expect("save alerts.json");
        let loaded = load_state(&path);
        assert_eq!(loaded.prefs, prefs);

        assert!(!loaded.prefs.should_alert(EventKind::WebcamAccess, "zoom.exe"));
        assert!(loaded.prefs.should_alert(EventKind::MicrophoneAccess, "zoom.exe"));
        assert!(loaded.prefs.should_alert(EventKind::NewConnection, "curl.exe"));
        assert!(!loaded
            .prefs
            .should_alert(EventKind::MicrophoneAccess, r"C:\Apps\OBS64.EXE"));

        let mut off = loaded.prefs.clone();
        off.enabled = false;
        assert!(!off.should_alert(EventKind::CriticalTemp, "CPU"));

        // Timed DND and publisher exclusion suppress alerts without clearing prefs.enabled.
        let mut dnd = loaded.prefs.clone();
        dnd.excluded_publishers = vec!["Acme Corp".to_string()];
        assert!(!dnd.should_alert_with_publisher(
            EventKind::AppUpdated,
            "tool.exe",
            Some("acme corp"),
            1_000,
        ));
        dnd.dnd_until_ms = Some(5_000);
        assert!(!dnd.should_alert_with_publisher(
            EventKind::CriticalTemp,
            "CPU",
            None,
            4_999,
        ));
        assert!(dnd.should_alert_with_publisher(
            EventKind::CriticalTemp,
            "CPU",
            None,
            5_000,
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
