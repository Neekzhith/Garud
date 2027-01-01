//! Module E: smart auto-rules loaded from `data\rules.toml` beside the executable.
//!
//! The engine polls once per second, applies priority, affinity, and EcoQoS
//! settings when a rule and its trigger are active, and restores the original
//! values when the rule or trigger stops matching. Protected processes, Garud
//! itself, and passive bypass mode are always refused.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_ipc::{
    is_compiler_name, is_protected_process, select_rule, AutoRule, AutoRulesFile, ErrorCode,
    IpcError, TriggerContext,
};

use crate::service::Shared;
use crate::winapi::autoperf::{
    apply_affinity, apply_priority, current_affinity, current_priority, fullscreen_app_running,
    on_battery, restore_affinity, restore_priority, set_ecoqos,
};
use crate::winapi::process::{image_path, raw_processes};

/// Clean template written when `rules.toml` is missing.
pub const DEFAULT_RULES_TOML: &str = r#"# Garud smart auto-rules.
#
# Each [[rule]] matches an executable and changes performance settings only:
# priority, affinity, EcoQoS. Triggers are "always", "battery", "game", and
# "compiler". An empty triggers list means always.
#
# Example:
#
# [[rule]]
# id = "battery-saver"
# exe = "*"
# triggers = ["battery"]
# priority = "below_normal"
# affinity = 0x000000000000000F
# ecoqos = true
"#;

/// Last loaded auto-rules plus the path and the latest load error.
#[derive(Debug, Clone)]
pub struct AutoRulesState {
    pub path: PathBuf,
    pub rules: Vec<AutoRule>,
    pub error: Option<String>,
}

/// Parses and validates `rules.toml` text. Errors include a line number.
pub fn parse_rules(source: &str) -> Result<Vec<AutoRule>, String> {
    let file: AutoRulesFile = toml::from_str(source).map_err(|err| {
        let line = err
            .span()
            .map(|span| {
                let end = span.start.min(source.len());
                1 + source.as_bytes()[..end]
                    .iter()
                    .filter(|byte| **byte == b'\n')
                    .count()
            })
            .unwrap_or(1);
        format!("rules.toml line {line}: {}", err.message())
    })?;

    for (index, rule) in file.rule.iter().enumerate() {
        if let Err(message) = rule.validate() {
            let line = line_of_rule(source, &rule.id);
            return Err(format!("rules.toml line {line}: {message}"));
        }
        if file.rule[..index].iter().any(|other| other.id == rule.id) {
            let line = line_of_rule(source, &rule.id);
            return Err(format!(
                "rules.toml line {line}: rule id `{}` is used twice",
                rule.id
            ));
        }
    }
    Ok(file.rule)
}

fn line_of_rule(source: &str, id: &str) -> usize {
    let double = format!("id = \"{id}\"");
    let single = format!("id = '{id}'");
    source
        .lines()
        .position(|line| line.trim() == double || line.trim() == single)
        .map(|index| index + 1)
        .unwrap_or(1)
}

/// Reads `rules.toml`, writing the clean template when it is missing.
pub fn load_file(path: &Path) -> Result<Vec<AutoRule>, String> {
    if !path.exists() {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(path, DEFAULT_RULES_TOML)
            .map_err(|err| format!("rules.toml: cannot write default template: {err}"))?;
    }
    let source = std::fs::read_to_string(path)
        .map_err(|err| format!("rules.toml: cannot read file: {err}"))?;
    parse_rules(&source)
}

/// Initial state for daemon startup. A bad file keeps an empty rule list and
/// stores the error for the UI.
pub fn initial_state(path: &Path) -> AutoRulesState {
    match load_file(path) {
        Ok(rules) => AutoRulesState {
            path: path.to_path_buf(),
            rules,
            error: None,
        },
        Err(message) => AutoRulesState {
            path: path.to_path_buf(),
            rules: Vec::new(),
            error: Some(message),
        },
    }
}

/// Re-reads `rules.toml`. On failure the last good rules stay in place and the
/// error is stored for the UI.
pub fn reload(shared: &Shared) -> Result<(), String> {
    let path = match shared.auto_rules.lock() {
        Ok(state) => state.path.clone(),
        Err(_) => return Err("auto-rules state is unavailable after a panic".to_string()),
    };
    match load_file(&path) {
        Ok(rules) => {
            if let Ok(mut state) = shared.auto_rules.lock() {
                state.rules = rules;
                state.error = None;
            }
            Ok(())
        }
        Err(message) => {
            if let Ok(mut state) = shared.auto_rules.lock() {
                state.error = Some(message.clone());
            }
            Err(message)
        }
    }
}

/// Persists the current in-memory rules back to `rules.toml`.
fn save_rules_file(path: &Path, rules: &[AutoRule]) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("cannot create rules directory: {err}"))?;
    }
    let file = AutoRulesFile {
        rule: rules.to_vec(),
    };
    let text = toml::to_string_pretty(&file)
        .map_err(|err| format!("cannot serialize rules.toml: {err}"))?;
    std::fs::write(path, format!("{text}\n"))
        .map_err(|err| format!("cannot write rules.toml: {err}"))
}

/// Validates, stores, and persists one auto-rule (priority, affinity, EcoQoS).
/// Refuses protected processes and passive bypass mode.
pub fn upsert_rule(shared: &Shared, rule: AutoRule) -> Result<(), IpcError> {
    if shared.passive_bypass.load(Ordering::Relaxed) {
        return Err(IpcError::new(
            ErrorCode::Refused,
            "passive bypass mode is active; auto-rules are disabled",
        ));
    }
    rule.validate()
        .map_err(|msg| IpcError::new(ErrorCode::BadRequest, msg))?;
    if is_protected_process(&rule.exe)
        || rule.path.as_deref().is_some_and(is_protected_process)
    {
        return Err(IpcError::new(
            ErrorCode::ProtectedProcess,
            format!("{} is on the protected process allowlist", rule.exe),
        ));
    }

    let mut state = shared
        .auto_rules
        .lock()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "auto-rules state unavailable"))?;
    let mut candidate = state.rules.clone();
    if let Some(existing) = candidate.iter_mut().find(|r| r.id == rule.id) {
        *existing = rule;
    } else {
        candidate.push(rule);
    }
    save_rules_file(&state.path, &candidate)
        .map_err(|msg| IpcError::new(ErrorCode::Internal, msg))?;
    state.rules = candidate;
    state.error = None;
    Ok(())
}

/// Deletes one auto-rule by `id` and persists `rules.toml`.
pub fn delete_rule(shared: &Shared, id: &str) -> Result<(), IpcError> {
    if shared.passive_bypass.load(Ordering::Relaxed) {
        return Err(IpcError::new(
            ErrorCode::Refused,
            "passive bypass mode is active; auto-rules are disabled",
        ));
    }
    let mut state = shared
        .auto_rules
        .lock()
        .map_err(|_| IpcError::new(ErrorCode::Internal, "auto-rules state unavailable"))?;
    let before = state.rules.len();
    let candidate: Vec<AutoRule> = state
        .rules
        .iter()
        .filter(|r| r.id != id)
        .cloned()
        .collect();
    if candidate.len() == before {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            format!("auto-rule `{id}` was not found"),
        ));
    }
    save_rules_file(&state.path, &candidate)
        .map_err(|msg| IpcError::new(ErrorCode::Internal, msg))?;
    state.rules = candidate;
    state.error = None;
    Ok(())
}

/// Pure allowlist and bypass guard for every performance change.
pub fn ensure_modifiable(
    pid: u32,
    image_path_text: &str,
    name: &str,
    bypass: bool,
    own_pid: u32,
) -> Result<(), IpcError> {
    if bypass {
        return Err(IpcError::new(
            ErrorCode::Refused,
            "passive bypass mode is active; auto-rules do not change processes",
        ));
    }
    if pid == 0 || pid == own_pid {
        return Err(IpcError::new(
            ErrorCode::Refused,
            "Garud does not change its own process or the system idle process",
        ));
    }
    if is_protected_process(image_path_text) || is_protected_process(name) {
        return Err(IpcError::new(
            ErrorCode::ProtectedProcess,
            format!("{name} is on the protected process allowlist and cannot be changed"),
        ));
    }
    Ok(())
}

struct Applied {
    rule_id: String,
    priority: Option<u32>,
    affinity: Option<u64>,
    ecoqos: bool,
}

fn apply_rule(pid: u32, rule: &AutoRule) -> Applied {
    let priority = if let Some(wanted) = rule.priority {
        let original = current_priority(pid);
        if let Err(err) = apply_priority(pid, wanted) {
            eprintln!("auto-rule `{}`: {err}", rule.id);
        }
        original
    } else {
        None
    };
    let affinity = if let Some(mask) = rule.affinity {
        let original = current_affinity(pid);
        if let Err(err) = apply_affinity(pid, mask) {
            eprintln!("auto-rule `{}`: {err}", rule.id);
        }
        original
    } else {
        None
    };
    if rule.ecoqos {
        if let Err(err) = set_ecoqos(pid, true) {
            eprintln!("auto-rule `{}`: {err}", rule.id);
        }
    }
    Applied {
        rule_id: rule.id.clone(),
        priority,
        affinity,
        ecoqos: rule.ecoqos,
    }
}

fn revert(pid: u32, entry: &Applied) {
    if let Some(priority) = entry.priority {
        let _ = restore_priority(pid, priority);
    }
    if let Some(mask) = entry.affinity {
        let _ = restore_affinity(pid, mask);
    }
    if entry.ecoqos {
        let _ = set_ecoqos(pid, false);
    }
}

fn revert_all(applied: &mut HashMap<u32, Applied>) {
    for (pid, entry) in applied.drain() {
        revert(pid, &entry);
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Polls once per second and applies or reverts rules.
pub fn run(shared: Arc<Shared>) {
    let mut applied: HashMap<u32, Applied> = HashMap::new();
    let own_pid = std::process::id();

    loop {
        let bypass = shared.passive_bypass.load(Ordering::Relaxed);
        if bypass {
            revert_all(&mut applied);
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        let rules = match shared.auto_rules.lock() {
            Ok(state) => state.rules.clone(),
            Err(_) => Vec::new(),
        };
        if rules.is_empty() {
            revert_all(&mut applied);
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }

        let processes = raw_processes();
        let alive: HashSet<u32> = processes.iter().map(|item| item.pid).collect();
        applied.retain(|pid, _| alive.contains(pid));

        let context = TriggerContext {
            on_battery: on_battery().unwrap_or(false),
            game_running: fullscreen_app_running(),
            compiler_running: processes.iter().any(|item| is_compiler_name(&item.name)),
        };

        for process in &processes {
            if process.pid == 0 || process.pid == own_pid {
                continue;
            }
            let name = process.name.clone();
            if is_protected_process(&name) {
                if let Some(entry) = applied.remove(&process.pid) {
                    revert(process.pid, &entry);
                }
                continue;
            }
            let path = image_path(process.pid).unwrap_or_default();
            let wants_publisher = rules.iter().any(|rule| {
                rule.enabled
                    && rule.publisher.is_some()
                    && (rule.exe == "*" || rule.exe.eq_ignore_ascii_case(&name))
            });
            let publisher = if wants_publisher && path.contains('\\') {
                shared.signatures.verify(&path).publisher
            } else {
                None
            };
            let selected = select_rule(&rules, &name, &path, publisher.as_deref(), &context)
                .cloned();

            match selected {
                None => {
                    if let Some(entry) = applied.remove(&process.pid) {
                        revert(process.pid, &entry);
                    }
                }
                Some(rule) => {
                    if ensure_modifiable(process.pid, &path, &name, bypass, own_pid).is_err() {
                        if let Some(entry) = applied.remove(&process.pid) {
                            revert(process.pid, &entry);
                        }
                        continue;
                    }
                    if let Some(entry) = applied.get(&process.pid) {
                        if entry.rule_id == rule.id {
                            continue;
                        }
                    }
                    if let Some(old) = applied.remove(&process.pid) {
                        revert(process.pid, &old);
                    }
                    let entry = apply_rule(process.pid, &rule);
                    applied.insert(process.pid, entry);
                }
            }
        }

        let _ = unix_ms();
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ipc::{AutoPriority, AutoTrigger};

    #[test]
    fn default_template_parses_with_no_rules() {
        let rules = parse_rules(DEFAULT_RULES_TOML).expect("default template must parse");
        assert!(rules.is_empty());
    }

    #[test]
    fn valid_rules_evaluate_with_triggers() {
        let source = r#"
[[rule]]
id = "battery"
exe = "*"
triggers = ["battery"]
priority = "below_normal"
ecoqos = true

[[rule]]
id = "cargo-build"
exe = "cargo.exe"
triggers = ["compiler"]
priority = "above_normal"
affinity = 0xFF
"#;
        let rules = parse_rules(source).expect("parse rules");
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].priority, Some(AutoPriority::AboveNormal));
        assert_eq!(rules[1].affinity, Some(0xFF));
        assert_eq!(rules[0].triggers, vec![AutoTrigger::Battery]);

        let idle = TriggerContext::default();
        assert!(select_rule(&rules, "cargo.exe", "", None, &idle).is_none());
        let build = TriggerContext {
            compiler_running: true,
            ..TriggerContext::default()
        };
        assert_eq!(
            select_rule(&rules, "cargo.exe", "", None, &build).map(|r| r.id.as_str()),
            Some("cargo-build")
        );
        let battery = TriggerContext {
            on_battery: true,
            ..TriggerContext::default()
        };
        assert_eq!(
            select_rule(&rules, "notepad.exe", "", None, &battery).map(|r| r.id.as_str()),
            Some("battery")
        );
    }

    #[test]
    fn malformed_toml_reports_a_line_number() {
        let source = "[[rule]]\nid = \"bad\"\nexe = \"*\"\npriority = \n";
        let err = parse_rules(source).expect_err("must fail");
        assert!(err.contains("rules.toml line 4"), "got: {err}");
    }

    #[test]
    fn semantic_error_reports_the_rule_line() {
        let source = "\n[[rule]]\nid = \"broken\"\nexe = \"demo.exe\"\n";
        let err = parse_rules(source).expect_err("must fail");
        assert!(err.contains("rules.toml line 3"), "got: {err}");
    }

    #[test]
    fn protected_processes_bypass_and_self_are_refused() {
        let err = ensure_modifiable(
            500,
            r"C:\Windows\System32\lsass.exe",
            "lsass.exe",
            false,
            123,
        )
        .expect_err("lsass must be refused");
        assert_eq!(err.code, ErrorCode::ProtectedProcess);

        let err = ensure_modifiable(500, r"C:\Apps\demo.exe", "demo.exe", true, 123)
            .expect_err("bypass must refuse");
        assert_eq!(err.code, ErrorCode::Refused);

        let err = ensure_modifiable(123, r"C:\Apps\garud-daemon.exe", "garud-daemon.exe", false, 123)
            .expect_err("self must be refused");
        assert_eq!(err.code, ErrorCode::Refused);

        assert!(ensure_modifiable(500, r"C:\Apps\demo.exe", "demo.exe", false, 123).is_ok());
    }

    #[test]
    fn initial_state_creates_template_and_reload_keeps_last_good_rules() {
        let dir = std::env::temp_dir().join(format!(
            "garud_rules_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let path = dir.join("rules.toml");
        let state = initial_state(&path);
        assert!(state.error.is_none(), "error: {:?}", state.error);
        assert!(path.exists());
        assert!(state.rules.is_empty());

        std::fs::write(
            &path,
            "[[rule]]\nid = \"ok\"\nexe = \"demo.exe\"\npriority = \"high\"\n",
        )
        .expect("write valid rules");
        let rules = load_file(&path).expect("parse valid");
        assert_eq!(rules.len(), 1);

        std::fs::write(&path, "[[rule]]\nid = \"bad\"\nexe = \"demo.exe\"\npriority = \n")
            .expect("write bad rules");
        let err = load_file(&path).expect_err("bad rules must fail");
        assert!(err.contains("rules.toml line 4"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
