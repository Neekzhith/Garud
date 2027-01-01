//! Module F: file-lock finder and confirmed unlock.
//!
//! Handle enumeration runs on a worker thread with a timeout so a slow query
//! cannot stall the pipe server. Unlock refuses protected processes and Garud
//! itself, and always needs explicit confirmation.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use core_ipc::{is_protected_process, ErrorCode, FileLockInfo, IpcError, Response};

use crate::controls::audit;
use crate::service::Shared;
use crate::winapi::handles::{
    close_remote_handle, file_identity_of, list_handles, object_of_handle, open_dup_process,
    open_path_handle, resolve_dos_path_in, IdentityProber,
};
use crate::winapi::process::{file_name, image_path, raw_processes, terminate};

/// A slow or blocked handle query is abandoned after this duration.
const QUERY_TIMEOUT: Duration = Duration::from_secs(20);

/// Finds every process with an open handle to `path` (file or folder).
pub fn find_locks(path: &str) -> Result<Vec<FileLockInfo>, IpcError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(IpcError::new(
            ErrorCode::BadRequest,
            "path must not be empty",
        ));
    }
    let canonical = std::fs::canonicalize(trimmed).map_err(|err| {
        IpcError::new(
            ErrorCode::NotFound,
            format!("cannot open `{trimmed}`: {err}"),
        )
    })?;
    let metadata = std::fs::metadata(&canonical).map_err(|err| {
        IpcError::new(
            ErrorCode::NotFound,
            format!("cannot read `{trimmed}`: {err}"),
        )
    })?;
    let path_text = canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_string();
    let is_dir = metadata.is_dir();
    let (sender, receiver) = mpsc::channel();
    let worker_path = path_text.clone();
    let spawn = std::thread::Builder::new()
        .name("filelock-scan".into())
        .spawn(move || {
            let result = scan(&worker_path, is_dir);
            let _ = sender.send(result);
        });
    if let Err(err) = spawn {
        return Err(IpcError::new(
            ErrorCode::Internal,
            format!("cannot start handle query worker: {err}"),
        ));
    }
    match receiver.recv_timeout(QUERY_TIMEOUT) {
        Ok(Ok(locks)) => Ok(locks),
        Ok(Err(err)) => Err(IpcError::new(ErrorCode::Internal, err)),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(IpcError::new(
            ErrorCode::Internal,
            "handle query timed out after 20 seconds",
        )),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(IpcError::new(
            ErrorCode::Internal,
            "handle query worker stopped without a result",
        )),
    }
}

fn scan(target: &str, is_dir: bool) -> Result<Vec<FileLockInfo>, String> {
    let own_pid = std::process::id();
    // Open our probe handle first so it is in the handle table we enumerate.
    let Some(own_file) = open_path_handle(target) else {
        return Err(format!("cannot open `{target}` for the handle scan"));
    };
    let own_raw = own_file.raw();
    let handles = match list_handles() {
        Ok(handles) => handles,
        Err(err) => {
            drop(own_file);
            return Err(err);
        }
    };
    let Some((_, file_type)) = object_of_handle(&handles, own_pid, own_raw) else {
        drop(own_file);
        return Err("cannot find the target handle in the system handle table".to_string());
    };
    let Some(target_identity) = file_identity_of(&own_file) else {
        drop(own_file);
        return Err("cannot read the target file identity".to_string());
    };
    drop(own_file);

    let kind = if is_dir { "Directory" } else { "File" }.to_string();
    let mut names: HashMap<u32, String> = HashMap::new();
    let mut locks: Vec<FileLockInfo> = Vec::new();
    let mut seen: HashSet<(u32, u64)> = HashSet::new();

    let mut candidates: Vec<_> = handles
        .into_iter()
        .filter(|handle| {
            handle.type_index == file_type
                && handle.pid != 0
                && handle.pid != 4
                && !(handle.pid == own_pid && handle.handle == own_raw)
        })
        .collect();
    candidates.sort_by_key(|handle| handle.pid);

    let Some(mut prober) = IdentityProber::new() else {
        return Err("cannot start handle identity prober".to_string());
    };
    let mut current_pid = u32::MAX;
    let mut process = None;
    for handle in candidates {
        if handle.pid != current_pid {
            current_pid = handle.pid;
            process = open_dup_process(current_pid);
        }
        let Some(process_ref) = process.as_ref() else {
            continue;
        };
        if !seen.insert((handle.pid, handle.handle)) {
            continue;
        }
        if prober.file_identity_in(process_ref, handle.handle) != Some(target_identity) {
            continue;
        }
        let dos = resolve_dos_path_in(process_ref, handle.handle)
            .unwrap_or_else(|| target.to_string());
        let name = names
            .entry(handle.pid)
            .or_insert_with(|| {
                image_path(handle.pid)
                    .map(|path| file_name(&path).to_string())
                    .unwrap_or_default()
            })
            .clone();
        locks.push(FileLockInfo {
            pid: handle.pid,
            name,
            handle_value: handle.handle,
            kind: kind.clone(),
            path: dos,
        });
    }
    locks.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then(a.handle_value.cmp(&b.handle_value))
    });
    Ok(locks)
}

/// Closes the handles that lock `path`, or kills their processes when `kill`
/// is true. Needs `confirm == true`; protected processes are always refused.
pub fn unlock(shared: &Shared, path: &str, confirm: bool, kill: bool) -> Response {
    if !confirm {
        audit(
            shared,
            "UnlockFile",
            None,
            false,
            "explicit confirmation is required",
        );
        return Response::Error(IpcError::new(
            ErrorCode::Refused,
            "explicit confirmation is required before unlocking a file",
        ));
    }
    if shared.passive_bypass.load(std::sync::atomic::Ordering::Relaxed) {
        audit(shared, "UnlockFile", None, false, "passive bypass is active");
        return Response::Error(IpcError::new(
            ErrorCode::Refused,
            "passive bypass mode is active; unlock is off",
        ));
    }

    let locks = match find_locks(path) {
        Ok(locks) => locks,
        Err(err) => {
            audit(shared, "UnlockFile", None, false, &err.message);
            return Response::Error(err);
        }
    };
    if locks.is_empty() {
        audit(shared, "UnlockFile", None, true, "no open handles found");
        return Response::Ok;
    }

    let process_names: HashMap<u32, String> = raw_processes()
        .into_iter()
        .map(|process| (process.pid, process.name))
        .collect();
    let own_pid = std::process::id();
    let mut refusals: Vec<String> = Vec::new();
    let mut killed: HashSet<u32> = HashSet::new();
    let mut closed = 0usize;

    for lock in &locks {
        if lock.pid == own_pid {
            refusals.push("own daemon process is never touched".to_string());
            continue;
        }
        let name = process_names
            .get(&lock.pid)
            .cloned()
            .unwrap_or_else(|| lock.name.clone());
        let full_path = image_path(lock.pid).unwrap_or_default();
        if is_protected_process(&name) || is_protected_process(&full_path) {
            refusals.push(format!(
                "{} (pid {}) is a protected process",
                if name.is_empty() { "unknown" } else { &name },
                lock.pid
            ));
            continue;
        }
        let result = if kill {
            if killed.contains(&lock.pid) {
                Ok(())
            } else {
                let outcome = terminate(lock.pid);
                if outcome.is_ok() {
                    killed.insert(lock.pid);
                }
                outcome
            }
        } else {
            close_remote_handle(lock.pid, lock.handle_value)
        };
        match result {
            Ok(()) => closed += 1,
            Err(err) => refusals.push(format!("pid {}: {err}", lock.pid)),
        }
    }

    let accepted = refusals.is_empty();
    audit(
        shared,
        "UnlockFile",
        None,
        accepted,
        &format!(
            "{}: {} action(s) done, {} refused",
            Path::new(path).display(),
            closed,
            refusals.len()
        ),
    );
    if accepted {
        Response::Ok
    } else {
        Response::Partial(refusals)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_path_reports_not_found() {
        let err = find_locks(r"C:\garud_no_such_path_12345\missing.txt")
            .expect_err("must fail");
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    #[test]
    fn empty_path_is_a_bad_request() {
        let err = find_locks("   ").expect_err("must fail");
        assert_eq!(err.code, ErrorCode::BadRequest);
    }
}
