//! Process controls with allowlist and bypass enforcement (Module B).
//!
//! Every control action checks, in order:
//! 1. passive bypass mode (Rule Set 1.3) — all actions refused;
//! 2. the immutable protected process allowlist (Rule Set 1.3);
//! 3. the caller target itself (never the daemon's own process).
//!
//! Every action writes one audit log row.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

thread_local! {
    static CURRENT_ACTOR: RefCell<String> = RefCell::new("pipe".to_string());
}

/// Temporarily sets the `audit_log.actor` string recorded on the current thread.
pub(crate) struct ScopedActor(String);

impl ScopedActor {
    pub(crate) fn new(actor: String) -> Self {
        let prev = CURRENT_ACTOR.with(|slot| std::mem::replace(&mut *slot.borrow_mut(), actor));
        Self(prev)
    }
}

impl Drop for ScopedActor {
    fn drop(&mut self) {
        let prev = std::mem::take(&mut self.0);
        CURRENT_ACTOR.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

use core_ipc::{
    is_protected_process, AuditEntry, ErrorCode, IpcError, ProcessRecord, Response,
    SignatureStatus,
};

use crate::service::Shared;
use crate::winapi::authenticode::SignatureInfo;
use crate::winapi::process::{
    details, file_name, ifeo_block_command, image_path, is_garud_ifeo_command, raw_processes,
    resume, suspend, terminate, RawProcess,
};
use crate::winapi::registry::{delete_ifeo_debugger, set_ifeo_debugger, IfeoCleanup};

pub(crate) fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Returns `true` when `path_or_name` refers to one of Garud's own binaries,
/// preventing accidental self-kill, self-suspend, or self-IFEO lockout.
pub fn is_garud_binary(path_or_name: &str) -> bool {
    let name = file_name(path_or_name).to_ascii_lowercase();
    matches!(name.as_str(), "garud-daemon.exe" | "garud-ui.exe" | "garud.exe")
}

/// Pure allowlist and bypass check. Kept separate so tests cover it directly.
pub fn refusal_reason(
    image_path: &str,
    name: &str,
    passive_bypass: bool,
) -> Option<IpcError> {
    if passive_bypass {
        return Some(IpcError::new(
            ErrorCode::Refused,
            "passive bypass mode is active; every control action is off",
        ));
    }
    if is_protected_process(image_path) || is_protected_process(name) {
        let label = if name.is_empty() { image_path } else { name };
        return Some(IpcError::new(
            ErrorCode::ProtectedProcess,
            format!("{label} is on the protected process allowlist and cannot be changed"),
        ));
    }
    if is_garud_binary(image_path) || is_garud_binary(name) {
        let label = if name.is_empty() { image_path } else { name };
        return Some(IpcError::new(
            ErrorCode::Refused,
            format!("{label} belongs to Garud and cannot be killed, suspended, or launch-blocked"),
        ));
    }
    None
}

fn bypass_error() -> IpcError {
    IpcError::new(
        ErrorCode::Refused,
        "passive bypass mode is active; every control action is off",
    )
}

pub(crate) fn audit(
    shared: &Shared,
    action: &str,
    target_pid: Option<u32>,
    accepted: bool,
    detail: &str,
) {
    let actor = CURRENT_ACTOR.with(|slot| slot.borrow().clone());
    let entry = AuditEntry {
        timestamp_ms: unix_ms(),
        actor,
        action: action.to_string(),
        target_pid,
        accepted,
        detail: detail.to_string(),
    };
    if let Ok(store) = shared.store.lock() {
        if let Err(err) = store.insert_audit(&entry) {
            eprintln!("audit insert failed: {err}");
        }
    }
}

fn finish(
    shared: &Shared,
    action: &str,
    target_pid: Option<u32>,
    outcome: Result<Response, IpcError>,
) -> Response {
    match outcome {
        Ok(response) => {
            audit(shared, action, target_pid, true, "ok");
            response
        }
        Err(err) => {
            audit(shared, action, target_pid, false, &err.message);
            Response::Error(err)
        }
    }
}

fn ensure_not_self(pid: u32) -> Result<(), IpcError> {
    if pid == 0 || pid == std::process::id() {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            format!("process {pid} cannot be changed by Garud"),
        ));
    }
    Ok(())
}

/// Finds a process name and image path from a snapshot plus the live path query.
fn resolve_target(raw: &[RawProcess], pid: u32) -> Result<(String, String), IpcError> {
    let name = raw
        .iter()
        .find(|process| process.pid == pid)
        .map(|process| process.name.clone())
        .unwrap_or_default();
    let path = image_path(pid).unwrap_or_else(|| name.clone());
    if name.is_empty() && path.is_empty() {
        return Err(IpcError::new(
            ErrorCode::NotFound,
            format!("process {pid} does not exist"),
        ));
    }
    Ok((path, name))
}

/// Builds the current process table with signature results.
pub fn list_processes(shared: &Shared) -> Vec<ProcessRecord> {
    let raw = raw_processes();
    let mut records = Vec::with_capacity(raw.len());

    for process in raw {
        let info = details(process.pid);
        let image_path = info
            .as_ref()
            .map(|item| item.image_path.clone())
            .filter(|path| !path.is_empty())
            .unwrap_or_else(|| process.name.clone());

        let signature = if image_path.contains('\\') {
            shared.signatures.verify(&image_path)
        } else {
            SignatureInfo {
                status: SignatureStatus::Unsigned,
                publisher: None,
            }
        };

        let mut record = ProcessRecord {
            pid: process.pid,
            parent_pid: process.parent_pid,
            image_path,
            command_line: info
                .as_ref()
                .map(|item| item.command_line.clone())
                .unwrap_or_default(),
            working_directory: info
                .as_ref()
                .map(|item| item.working_directory.clone())
                .unwrap_or_default(),
            start_time_ms: info.as_ref().map(|item| item.start_time_ms).unwrap_or(0),
            end_time_ms: None,
            exit_code: None,
            user: info
                .as_ref()
                .map(|item| item.user.clone())
                .unwrap_or_default(),
            session_id: info.as_ref().map(|item| item.session_id).unwrap_or(0),
            integrity: info
                .as_ref()
                .map(|item| item.integrity)
                .unwrap_or_default(),
            signature: signature.status,
            publisher: signature.publisher,
        };
        if record.user.is_empty() && record.image_path.is_empty() {
            record.user.clear();
        }
        records.push(record);
    }

    records.sort_by_key(|record| record.pid);
    records
}

pub fn kill_process(shared: &Shared, pid: u32) -> Response {
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        ensure_not_self(pid)?;
        let raw = raw_processes();
        let (path, name) = resolve_target(&raw, pid)?;
        if let Some(err) = refusal_reason(&path, &name, false) {
            return Err(err);
        }
        terminate(pid).map_err(|message| IpcError::new(ErrorCode::Refused, message))?;
        Ok(Response::Ok)
    })();
    finish(shared, "KillProcess", Some(pid), outcome)
}

pub fn kill_tree(shared: &Shared, root_pid: u32) -> Response {
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        ensure_not_self(root_pid)?;
        let raw = raw_processes();
        let (root_path, root_name) = resolve_target(&raw, root_pid)?;
        if let Some(err) = refusal_reason(&root_path, &root_name, false) {
            return Err(err);
        }

        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for process in &raw {
            children
                .entry(process.parent_pid)
                .or_default()
                .push(process.pid);
        }

        let mut stack = vec![root_pid];
        let mut visited = std::collections::HashSet::new();
        let mut refused: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();

        while let Some(pid) = stack.pop() {
            if !visited.insert(pid) {
                continue;
            }
            if pid == std::process::id() {
                continue;
            }
            let (path, name) = resolve_target(&raw, pid)?;
            if is_protected_process(&path) || is_protected_process(&name) {
                // Kill Tree stops at a protected process and reports a partial result.
                refused.push(format!(
                    "{} (pid {pid}) is protected; its subtree is skipped",
                    if name.is_empty() { path } else { name }
                ));
                continue;
            }
            for child in children.get(&pid).into_iter().flatten() {
                stack.push(*child);
            }
            match terminate(pid) {
                Ok(()) => {}
                Err(message) if pid != root_pid => failed.push(message),
                Err(message) => return Err(IpcError::new(ErrorCode::Refused, message)),
            }
        }

        if refused.is_empty() && failed.is_empty() {
            Ok(Response::Ok)
        } else {
            refused.extend(failed);
            Ok(Response::Partial(refused))
        }
    })();
    finish(shared, "KillTree", Some(root_pid), outcome)
}

pub fn suspend_process(shared: &Shared, pid: u32) -> Response {
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        ensure_not_self(pid)?;
        let raw = raw_processes();
        let (path, name) = resolve_target(&raw, pid)?;
        if let Some(err) = refusal_reason(&path, &name, false) {
            return Err(err);
        }
        suspend(pid).map_err(|message| IpcError::new(ErrorCode::Refused, message))?;
        Ok(Response::Ok)
    })();
    finish(shared, "SuspendProcess", Some(pid), outcome)
}

pub fn resume_process(shared: &Shared, pid: u32) -> Response {
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        ensure_not_self(pid)?;
        let raw = raw_processes();
        let (path, name) = resolve_target(&raw, pid)?;
        if let Some(err) = refusal_reason(&path, &name, false) {
            return Err(err);
        }
        resume(pid).map_err(|message| IpcError::new(ErrorCode::Refused, message))?;
        Ok(Response::Ok)
    })();
    finish(shared, "ResumeProcess", Some(pid), outcome)
}

/// Stops matching running processes. Used as the ETW termination fallback.
fn terminate_matching<F: Fn(&str) -> bool>(shared: &Shared, matches: F) -> usize {
    let mut count = 0usize;
    for process in raw_processes() {
        if process.pid == std::process::id() || is_protected_process(&process.name) {
            continue;
        }
        let path = image_path(process.pid).unwrap_or_else(|| process.name.clone());
        if is_protected_process(&path) {
            continue;
        }
        if matches(&path) && terminate(process.pid).is_ok() {
            count += 1;
        }
    }
    let _ = shared;
    count
}

/// Validates an executable filename passed to `DisableApp` before touching
/// `HKLM\...\Image File Execution Options`.
pub fn validate_ifeo_image_name(image_name: &str) -> Result<String, IpcError> {
    let trimmed = image_name.trim();
    if trimmed.is_empty() {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "image_name is empty",
        ));
    }
    if trimmed.ends_with('\\') || trimmed.ends_with('/') {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "image_name must name an executable file, not a directory",
        ));
    }
    let name = file_name(trimmed);
    if name.is_empty() || name == "." || name == ".." {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "image_name is invalid",
        ));
    }
    if name.len() > 255 {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "image_name exceeds 255 characters",
        ));
    }
    if name.chars().any(|c| {
        (c as u32) < 0x20
            || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*')
    }) {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "image_name contains invalid Windows filename characters",
        ));
    }
    if name.len() < 5 || !name.to_ascii_lowercase().ends_with(".exe") {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "image_name must end with .exe",
        ));
    }
    Ok(name.to_string())
}

pub fn disable_app(shared: &Shared, image_name: &str) -> Response {
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        let name = validate_ifeo_image_name(image_name)?;
        if let Some(err) = refusal_reason(&name, &name, false) {
            return Err(err);
        }

        set_ifeo_debugger(&name, &ifeo_block_command())
            .map_err(|message| IpcError::new(ErrorCode::Internal, message))?;

        if let Ok(mut list) = shared.disabled_apps.lock() {
            if !list.iter().any(|item| item.eq_ignore_ascii_case(&name)) {
                list.push(name.clone());
            }
        }
        if let Ok(store) = shared.store.lock() {
            if let Err(err) = store.insert_disabled_app(&name) {
                eprintln!("cannot persist disabled app {name}: {err}");
            }
        }

        // ETW termination fallback for processes that are already running.
        terminate_matching(shared, |path| {
            file_name(path).eq_ignore_ascii_case(&name)
        });
        Ok(Response::Ok)
    })();
    finish(shared, "DisableApp", None, outcome)
}

pub fn enable_app(shared: &Shared, image_name: &str) -> Response {
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        let name = validate_ifeo_image_name(image_name)?;
        // Allow EnableApp to revert Garud's own binaries if ever externally blocked,
        // while still honoring passive bypass and protected OS allowlist.
        if is_protected_process(&name) {
            return Err(IpcError::new(
                ErrorCode::ProtectedProcess,
                format!("{name} is on the protected process allowlist and cannot be changed"),
            ));
        }
        match delete_ifeo_debugger(&name, is_garud_ifeo_command) {
            Ok(IfeoCleanup::Removed) | Ok(IfeoCleanup::Absent) => {}
            Ok(IfeoCleanup::SkippedThirdParty(cmd)) => {
                return Err(IpcError::new(
                    ErrorCode::Refused,
                    format!(
                        "left non-Garud IFEO Debugger for {name} untouched ({cmd})"
                    ),
                ));
            }
            Err(message) => return Err(IpcError::new(ErrorCode::Internal, message)),
        }
        if let Ok(mut list) = shared.disabled_apps.lock() {
            list.retain(|item| !item.eq_ignore_ascii_case(&name));
        }
        if let Ok(store) = shared.store.lock() {
            if let Err(err) = store.remove_disabled_app(&name) {
                eprintln!("cannot remove disabled app {name}: {err}");
            }
        }
        Ok(Response::Ok)
    })();
    finish(shared, "EnableApp", None, outcome)
}

pub fn enable_publisher(shared: &Shared, publisher: &str) -> Response {
    let wanted = publisher.trim().to_string();
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        if wanted.is_empty() {
            return Err(IpcError::new(
                ErrorCode::BadRequest,
                "publisher is empty",
            ));
        }
        if let Ok(mut list) = shared.disabled_publishers.lock() {
            list.retain(|item| !item.eq_ignore_ascii_case(&wanted));
        }
        if let Ok(store) = shared.store.lock() {
            if let Err(err) = store.remove_disabled_publisher(&wanted) {
                eprintln!("cannot remove disabled publisher {wanted}: {err}");
            }
        }
        Ok(Response::Ok)
    })();
    finish(shared, "EnablePublisher", None, outcome)
}

pub fn disable_publisher(shared: &Shared, publisher: &str) -> Response {
    let wanted = publisher.trim().to_string();
    let outcome = (|| -> Result<Response, IpcError> {
        if shared.passive_bypass.load(Ordering::Relaxed) {
            return Err(bypass_error());
        }
        if wanted.is_empty() {
            return Err(IpcError::new(
                ErrorCode::BadRequest,
                "publisher is empty",
            ));
        }

        if let Ok(mut list) = shared.disabled_publishers.lock() {
            if !list.iter().any(|item| item.eq_ignore_ascii_case(&wanted)) {
                list.push(wanted.clone());
            }
        }
        if let Ok(store) = shared.store.lock() {
            if let Err(err) = store.insert_disabled_publisher(&wanted) {
                eprintln!("cannot persist disabled publisher {wanted}: {err}");
            }
        }

        terminate_matching(shared, |path| {
            let signature = shared.signatures.verify(path);
            signature
                .publisher
                .is_some_and(|name| name.eq_ignore_ascii_case(&wanted))
        });
        Ok(Response::Ok)
    })();
    finish(shared, "DisablePublisher", None, outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_refuses_protected_processes() {
        let err = refusal_reason(r"C:\Windows\System32\lsass.exe", "lsass.exe", false)
            .expect("lsass must be refused");
        assert_eq!(err.code, ErrorCode::ProtectedProcess);

        let err = refusal_reason("System", "System", false).expect("System must be refused");
        assert_eq!(err.code, ErrorCode::ProtectedProcess);

        assert!(refusal_reason(r"C:\Apps\demo.exe", "demo.exe", false).is_none());
        for own in [
            r"C:\Program Files\Garud\garud-daemon.exe",
            r"C:\Program Files\Garud\garud-ui.exe",
            r"C:\Program Files\Garud\garud.exe",
        ] {
            let err = refusal_reason(own, "", false).expect("garud binary must be refused");
            assert_eq!(err.code, ErrorCode::Refused);
        }
    }

    #[test]
    fn bypass_refuses_every_target() {
        let err = refusal_reason(r"C:\Apps\demo.exe", "demo.exe", true)
            .expect("bypass must refuse");
        assert_eq!(err.code, ErrorCode::Refused);
    }

    #[test]
    fn validate_ifeo_image_name_rejects_bad_inputs() {
        assert_eq!(validate_ifeo_image_name("demo.exe").unwrap(), "demo.exe");
        assert_eq!(
            validate_ifeo_image_name(r"C:\Apps\demo.EXE").unwrap(),
            "demo.EXE"
        );
        for bad in [
            "",
            "   ",
            ".",
            "..",
            ".exe",
            "demo",
            "demo.dll",
            r"C:\Apps\",
            "bad:name.exe",
            "bad*name.exe",
            "bad?name.exe",
            "bad\"name.exe",
            "bad<name>.exe",
            "bad|name.exe",
            "bad\0name.exe",
            "bad\nname.exe",
        ] {
            assert!(
                validate_ifeo_image_name(bad).is_err(),
                "expected invalid: {bad:?}"
            );
        }
        let too_long = format!("{}.exe", "a".repeat(252));
        assert!(validate_ifeo_image_name(&too_long).is_err());
    }
}
