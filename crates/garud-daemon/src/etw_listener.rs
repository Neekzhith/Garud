//! Consumes `Microsoft-Windows-Kernel-Process` events from the ETW listener.
//!
//! Start events create one process history row and apply the disabled app and
//! disabled publisher termination fallback. Stop events fill in end time and
//! exit code. The consumer never panics a thread on a single bad event.

use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::Arc;

use core_ipc::{is_protected_process, EventKind, EventPin, ProcessRecord, SignatureStatus};

use crate::activity_events::{
    check_app_version_update, record_new_app_if_first_seen, try_claim_unsigned_alert,
};
use crate::alerts;
use crate::events::record_event;
use crate::service::{etw_restart_backoff_ms, sleep_interruptible, Shared};
use crate::winapi::authenticode::SignatureInfo;
use crate::winapi::etw::{nt_to_dos_path, EtwProcessEvent, TraceSession};
use crate::winapi::process::{details, file_name, terminate};

/// Starts the ETW process session and automatically recovers with bounded backoff
/// if the session stops (for example after sleep/hibernate).
///
/// Without administrator rights (`ERROR_ACCESS_DENIED`), logs once and exits
/// cleanly so the daemon keeps running with polling-based listings.
pub fn run(shared: Arc<Shared>) {
    let mut attempt: u32 = 0;
    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        let started = std::time::Instant::now();
        match TraceSession::start() {
            Ok(session) => {
                let (sender, receiver) = std::sync::mpsc::channel();
                let consumer_shared = Arc::clone(&shared);
                let consumer = match std::thread::Builder::new()
                    .name("etw-consumer".into())
                    .spawn(move || consume(consumer_shared, receiver))
                {
                    Ok(h) => h,
                    Err(err) => {
                        eprintln!("cannot start ETW consumer thread: {err}");
                        break;
                    }
                };
                println!("ETW process listener active (Microsoft-Windows-Kernel-Process)");
                if let Err(err) = session.consume(sender) {
                    eprintln!("ETW process listener stopped: {err}");
                }
                let _ = consumer.join();
                if started.elapsed() >= std::time::Duration::from_secs(30) {
                    attempt = 0;
                }
            }
            Err(err) => {
                if err.raw_os_error() == Some(5) {
                    eprintln!(
                        "ETW process listener unavailable: {err} (administrator rights are required)"
                    );
                    break;
                }
                eprintln!("ETW process listener start failed: {err}");
            }
        }
        let delay = etw_restart_backoff_ms(attempt);
        attempt = attempt.saturating_add(1);
        if sleep_interruptible(&shared, delay) {
            break;
        }
    }
}

fn consume(shared: Arc<Shared>, receiver: Receiver<EtwProcessEvent>) {
    for event in receiver {
        match event {
            EtwProcessEvent::Start {
                pid,
                parent_pid,
                session_id,
                image_name,
                start_time_ms,
            } => handle_start(
                &shared,
                pid,
                parent_pid,
                session_id,
                image_name,
                start_time_ms,
            ),
            EtwProcessEvent::Stop {
                pid,
                exit_code,
                end_time_ms,
            } => {
                if let Ok(store) = shared.store.lock() {
                    if let Err(err) = store.record_process_stop(pid, exit_code, end_time_ms) {
                        eprintln!("cannot record process stop for {pid}: {err}");
                    }
                }
            }
        }
    }
}

fn handle_start(
    shared: &Shared,
    pid: u32,
    parent_pid: u32,
    session_id: u32,
    image_name: String,
    start_time_ms: i64,
) {
    let info = details(pid);
    let raw_path = info
        .as_ref()
        .map(|item| item.image_path.clone())
        .filter(|path| !path.is_empty())
        .unwrap_or(image_name);
    let image_path = nt_to_dos_path(&raw_path);
    let name = file_name(&image_path).to_string();

    apply_disabled_fallback(shared, pid, &image_path, &name);

    let is_readable_file = !image_path.is_empty()
        && image_path.contains('\\')
        && std::path::Path::new(&image_path).is_file();
    let signature = if is_readable_file {
        shared.signatures.verify(&image_path)
    } else {
        SignatureInfo {
            status: SignatureStatus::Unsigned,
            publisher: None,
        }
    };

    let record = ProcessRecord {
        pid,
        parent_pid,
        image_path,
        command_line: info
            .as_ref()
            .map(|item| item.command_line.clone())
            .unwrap_or_default(),
        working_directory: info
            .as_ref()
            .map(|item| item.working_directory.clone())
            .unwrap_or_default(),
        start_time_ms: if start_time_ms > 0 {
            start_time_ms
        } else {
            info.as_ref().map(|item| item.start_time_ms).unwrap_or(0)
        },
        end_time_ms: None,
        exit_code: None,
        user: info
            .as_ref()
            .map(|item| item.user.clone())
            .unwrap_or_default(),
        session_id: info
            .as_ref()
            .map(|item| item.session_id)
            .filter(|value| *value != 0)
            .unwrap_or(session_id),
        integrity: info
            .as_ref()
            .map(|item| item.integrity)
            .unwrap_or_default(),
        signature: signature.status,
        publisher: signature.publisher,
    };

    if let Ok(store) = shared.store.lock() {
        if let Err(err) = store.insert_process_start(&record) {
            eprintln!("cannot record process start for {pid}: {err}");
        }
    }

    if is_readable_file
        && !name.is_empty()
        && !is_protected_process(&record.image_path)
        && !is_protected_process(&name)
    {
        let now_ms = if record.start_time_ms > 0 {
            record.start_time_ms
        } else {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
                .unwrap_or(0)
        };
        let updated = check_app_version_update(
            shared,
            &record.image_path,
            &name,
            record.publisher.as_deref(),
            now_ms,
        );
        let newly_seen = if !updated {
            record_new_app_if_first_seen(
                shared,
                &record.image_path,
                &name,
                record.signature,
                record.publisher.as_deref(),
                pid,
                now_ms,
            )
        } else {
            false
        };
        if !updated
            && !newly_seen
            && record.signature == SignatureStatus::Unsigned
            && alerts::should_alert_for(
                shared,
                EventKind::UnsignedLaunch,
                &name,
                &record.image_path,
                record.publisher.as_deref(),
            )
            && try_claim_unsigned_alert(shared, &name, &record.image_path, now_ms)
        {
            let pin = EventPin {
                timestamp_ms: now_ms,
                kind: EventKind::UnsignedLaunch,
                subject: name.clone(),
                detail: format!("Started unsigned app {name} (PID {pid})"),
            };
            record_event(shared, &pin, None, Some(&record.image_path));
        }
    }
}

/// Terminates a new process when its app or its publisher is disabled.
fn apply_disabled_fallback(shared: &Shared, pid: u32, image_path: &str, name: &str) {
    if shared.passive_bypass.load(Ordering::Relaxed)
        || pid == std::process::id()
        || is_protected_process(image_path)
        || is_protected_process(name)
        || name.is_empty()
    {
        return;
    }

    let app_disabled = shared
        .disabled_apps
        .lock()
        .map(|list| list.iter().any(|item| item.eq_ignore_ascii_case(name)))
        .unwrap_or(false);
    if app_disabled {
        let _ = terminate(pid);
        return;
    }

    let publishers = shared
        .disabled_publishers
        .lock()
        .map(|list| list.clone())
        .unwrap_or_default();
    if publishers.is_empty() || !image_path.contains('\\') {
        return;
    }
    let signature = shared.signatures.verify(image_path);
    if let Some(publisher) = signature.publisher {
        if publishers
            .iter()
            .any(|item| item.eq_ignore_ascii_case(&publisher))
        {
            let _ = terminate(pid);
        }
    }
}
