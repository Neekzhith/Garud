//! Module D: tamper watchdog for hosts, Startup folders, Run keys, and
//! browser extension folders.
//!
//! The first snapshot of each target is a baseline, not an alert. Later
//! changes emit one pin with before and after values when readable. The
//! monitor is read-only and never reverts a change.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_ipc::{EventKind, EventPin};

use crate::events::record_event;
use crate::service::Shared;
use crate::winapi::dirwatch::DirWatch;
use crate::winapi::regwatch::{read_string_values, RegKey, RegRoot};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        let mut out: String = text.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

/// Summarizes changed lines between two snapshots.
pub fn diff_lines(before: &str, after: &str) -> String {
    if before.is_empty() {
        return "entries added".to_string();
    }
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let mut changes = Vec::new();
    for line in &new {
        if !old.contains(line) {
            changes.push(format!("+ {line}"));
        }
    }
    for line in &old {
        if !new.contains(line) {
            changes.push(format!("- {line}"));
        }
    }
    if changes.is_empty() {
        "changed".to_string()
    } else {
        truncate(&changes.join("; "), 300)
    }
}

fn emit_tamper(
    shared: &Shared,
    kind: EventKind,
    subject: &str,
    detail: String,
    before: &str,
    after: &str,
) {
    let pin = EventPin {
        timestamp_ms: unix_ms(),
        kind,
        subject: subject.to_string(),
        detail,
    };
    record_event(shared, &pin, Some(before), Some(after));
}

fn format_run_values(values: &[(String, String)]) -> String {
    values
        .iter()
        .map(|(name, value)| format!("{name} = {value}"))
        .collect::<Vec<String>>()
        .join("\n")
}

/// Lists relative paths under a directory, up to `depth` levels deep.
fn snapshot_tree(root: &Path, depth: usize) -> String {
    fn walk(base: &Path, current: &Path, depth: usize, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(current) else {
            return;
        };
        let mut names: Vec<PathBuf> = entries.filter_map(|entry| entry.ok().map(|e| e.path())).collect();
        names.sort();
        for path in names {
            let relative = path
                .strip_prefix(base)
                .map(|rel| rel.to_string_lossy().replace('/', "\\"))
                .unwrap_or_else(|_| path.to_string_lossy().into_owned());
            out.push(relative);
            if depth > 1 && path.is_dir() {
                walk(base, &path, depth - 1, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, depth, &mut out);
    truncate(&out.join("\n"), 4000)
}

fn snapshot_for(path: &Path, hosts_file: bool) -> String {
    if hosts_file {
        let file = path.join("hosts");
        match std::fs::read(&file) {
            Ok(bytes) => truncate(&String::from_utf8_lossy(&bytes), 4000),
            Err(_) => String::new(),
        }
    } else {
        snapshot_tree(path, 2)
    }
}

/// Starts every tamper watcher thread.
///
/// Run keys are watched once at startup. Folder targets that are missing on
/// first read are re-checked every 30 seconds so a folder created later
/// (for example a newly created Chrome profile) starts being watched without
/// a CPU-spinning poll loop.
pub fn run(shared: Arc<Shared>) {
    for (label, root) in [("HKCU Run", RegRoot::Hkcu), ("HKLM Run", RegRoot::Hklm)] {
        let shared = Arc::clone(&shared);
        let spawn = std::thread::Builder::new()
            .name(format!("tamper-run-{}", label.replace(' ', "-")))
            .spawn(move || watch_run_key(shared, label, root));
        if let Err(err) = spawn {
            eprintln!("cannot start Run key watcher: {err}");
        }
    }

    let mut watched: HashSet<PathBuf> = HashSet::new();
    loop {
        for (label, path, kind, hosts_file) in tamper_targets() {
            if watched.contains(&path) {
                continue;
            }
            let exists = path.exists();
            if hosts_file && !exists {
                continue;
            }
            if !exists {
                continue;
            }
            watched.insert(path.clone());
            let shared = Arc::clone(&shared);
            let thread_name = format!("tamper-{}", label.replace(' ', "-"));
            let label: &'static str = Box::leak(label.into_boxed_str());
            let spawn = std::thread::Builder::new()
                .name(thread_name)
                .spawn(move || watch_folder(shared, label, path, kind, hosts_file));
            if let Err(err) = spawn {
                eprintln!("cannot start tamper watcher thread: {err}");
            }
        }
        // Re-scan periodically so startup-missing folders get picked up.
        // 30 s keeps CPU cost near zero while still reacting to new profiles.
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// Builds the list of filesystem tamper targets from the current environment.
/// Called on each re-scan so folders created after startup are discovered.
fn tamper_targets() -> Vec<(String, PathBuf, EventKind, bool)> {
    let mut targets: Vec<(String, PathBuf, EventKind, bool)> = Vec::new();
    let system_root = env_dir("SystemRoot").or_else(|| env_dir("WINDIR"));
    if let Some(system_root) = system_root {
        targets.push((
            "hosts".to_string(),
            system_root.join(r"System32\drivers\etc"),
            EventKind::HostsFileEdit,
            true,
        ));
    }
    if let Some(appdata) = env_dir("APPDATA") {
        targets.push((
            "User Startup".to_string(),
            appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            EventKind::StartupEntryEdit,
            false,
        ));
        targets.push((
            "Firefox extensions".to_string(),
            appdata.join(r"Mozilla\Firefox\Profiles"),
            EventKind::BrowserExtensionChange,
            false,
        ));
    }
    if let Some(program_data) = env_dir("ProgramData") {
        targets.push((
            "Common Startup".to_string(),
            program_data.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
            EventKind::StartupEntryEdit,
            false,
        ));
    }
    if let Some(local) = env_dir("LOCALAPPDATA") {
        for (label, relative) in [
            ("Chrome extensions", r"Google\Chrome\User Data\Default\Extensions"),
            ("Edge extensions", r"Microsoft\Edge\User Data\Default\Extensions"),
            (
                "Brave extensions",
                r"BraveSoftware\Brave-Browser\User Data\Default\Extensions",
            ),
        ] {
            targets.push((
                label.to_string(),
                local.join(relative),
                EventKind::BrowserExtensionChange,
                false,
            ));
        }
    }
    targets
}

fn watch_run_key(shared: Arc<Shared>, label: &'static str, root: RegRoot) {
    let Some(key) = RegKey::open(root, RUN_SUBKEY) else {
        eprintln!("tamper watch: {label} key is not available");
        return;
    };
    let mut before = read_string_values(root, RUN_SUBKEY).unwrap_or_default();
    let mut before_text = format_run_values(&before);
    loop {
        let _ = key.wait_change(false, 500);
        std::thread::sleep(Duration::from_millis(150));
        let Some(after) = read_string_values(root, RUN_SUBKEY) else {
            continue;
        };
        if after == before {
            continue;
        }
        let after_text = format_run_values(&after);
        let detail = format!("{label} changed: {}", diff_lines(&before_text, &after_text));
        emit_tamper(
            &shared,
            EventKind::StartupEntryEdit,
            label,
            detail,
            &truncate(&before_text, 2000),
            &truncate(&after_text, 2000),
        );
        before = after;
        before_text = after_text;
    }
}

fn watch_folder(
    shared: Arc<Shared>,
    label: &'static str,
    path: PathBuf,
    kind: EventKind,
    hosts_file: bool,
) {
    let mut before = snapshot_for(&path, hosts_file);
    let path_text = path.to_string_lossy().into_owned();

    if let Some(watch) = DirWatch::open(&path_text) {
        let mut buffer = vec![0u8; 16 * 1024];
        loop {
            let Some(names) = watch.next_change(&mut buffer) else {
                break;
            };
            if hosts_file
                && !names
                    .iter()
                    .any(|name| name.eq_ignore_ascii_case("hosts"))
            {
                continue;
            }
            // Coalesce the burst of notifications one save produces.
            std::thread::sleep(Duration::from_millis(250));
            let after = snapshot_for(&path, hosts_file);
            if after == before {
                continue;
            }
            let detail = if hosts_file {
                "hosts file changed".to_string()
            } else {
                format!("{label} changed: {}", diff_lines(&before, &after))
            };
            emit_tamper(&shared, kind, label, detail, &before, &after);
            before = after;
        }
    }

    // Fallback when directory notifications are not available: compare snapshots.
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let after = snapshot_for(&path, hosts_file);
        if after == before {
            continue;
        }
        let detail = if hosts_file {
            "hosts file changed".to_string()
        } else {
            format!("{label} changed: {}", diff_lines(&before, &after))
        };
        emit_tamper(&shared, kind, label, detail, &before, &after);
        before = after;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_lines_names_added_and_removed_entries() {
        let before = "A = one.exe\nB = two.exe";
        let after = "A = one.exe\nC = three.exe";
        let summary = diff_lines(before, after);
        assert!(summary.contains("+ C = three.exe"));
        assert!(summary.contains("- B = two.exe"));
        assert_eq!(diff_lines("", "A = one.exe"), "entries added");
    }

    #[test]
    fn missing_folder_snapshot_is_empty() {
        let path = std::env::temp_dir().join(format!(
            "garud_missing_folder_{}",
            std::process::id()
        ));
        assert_eq!(snapshot_tree(&path, 2), "");
    }
}
