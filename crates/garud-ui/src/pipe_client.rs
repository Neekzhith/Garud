//! The connection to the daemon lives on a single background worker thread, so
//! the UI never blocks while the daemon is busy or not running.
//!
//! The worker opens the Named Pipe `\\.\pipe\garud_ipc` using safe `std::fs`
//! (`OpenOptions`), services both periodic 1 Hz telemetry polls and immediate
//! on-demand commands (history queries, sockets, insights, file locks, rules,
//! and process actions), and wakes the UI via `egui::Context::request_repaint`.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use core_ipc::{
    check_version, read_frame, write_frame, AppRule, ClientMessage, HistoryResolution, Request,
    Response, ServerMessage, TimestampMs, PIPE_NAME,
};

/// Win32 `ERROR_PIPE_BUSY`: all pipe instances are busy.
const ERROR_PIPE_BUSY: i32 = 231;

/// Win32 `ERROR_ACCESS_DENIED`: the pipe exists but this caller was denied.
const ERROR_ACCESS_DENIED: i32 = 5;

/// Win32 `ERROR_FILE_NOT_FOUND` / `ERROR_PATH_NOT_FOUND`: no pipe exists.
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_PATH_NOT_FOUND: i32 = 3;

/// Pipe rights requested by the UI: read/write data without
/// `FILE_CREATE_PIPE_INSTANCE` (0x0004). `OpenOptions::read(true).write(true)`
/// asks for `GENERIC_WRITE`, which expands to include that bit on a named pipe
/// and is denied to non-elevated clients by the daemon's DACL.
const PIPE_CLIENT_ACCESS: u32 = 0x0012_019B;

/// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: lets the server inspect
/// client identity without granting impersonation rights.
const PIPE_SQOS_FLAGS: u32 = 0x0010_0000 | 0x0001_0000;

/// Why the pipe connection failed, so the offline banner can explain it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OfflineKind {
    /// No pipe exists: the daemon is not running.
    #[default]
    NotFound,
    /// The pipe exists but the caller was denied access (`ERROR_ACCESS_DENIED`).
    AccessDenied,
    /// Another transport or protocol failure.
    Other,
}

/// A pipe connection or transport error reported to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeError {
    pub kind: OfflineKind,
    pub message: String,
}

impl PipeError {
    fn new(kind: OfflineKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// One answer from the daemon, as the UI thread sees it.
#[derive(Debug, Clone, PartialEq)]
pub enum UiEvent {
    Snapshot(core_ipc::TelemetryFrame),
    Processes(Vec<core_ipc::ProcessRecord>),
    ProcessHistory {
        from_ms: TimestampMs,
        to_ms: TimestampMs,
        processes: Vec<core_ipc::ProcessRecord>,
    },
    ProcessSamples(Vec<core_ipc::ProcessSample>),
    Events(Vec<core_ipc::EventPin>),
    Rules(core_ipc::RuleSet),
    AutoRules {
        rules: Vec<core_ipc::AutoRule>,
        error: Option<String>,
    },
    AlertPrefs(core_ipc::AlertPrefs),
    History {
        span_seconds: i64,
        frames: Vec<core_ipc::TelemetryFrame>,
    },
    Sockets(Vec<core_ipc::SocketRecord>),
    AppInsights(core_ipc::AppInsight),
    AppIcons(core_ipc::AppIconBatch),
    FileLocks {
        path: String,
        locks: Vec<core_ipc::FileLockInfo>,
    },
    Services(Vec<core_ipc::ServiceInfo>),
    ProcessModules {
        pid: u32,
        modules: Vec<core_ipc::LoadedModuleInfo>,
    },
    ProcessPrivileges {
        pid: u32,
        privileges: Vec<core_ipc::TokenPrivilegeInfo>,
    },
    ProcessHandles {
        pid: u32,
        handles: Vec<core_ipc::ProcessHandleInfo>,
    },
    ActionResult {
        message: String,
        is_error: bool,
    },
    EnforcementChanged {
        enabled: bool,
        error: Option<String>,
    },
    Error(PipeError),
}

/// On-demand requests sent from the UI thread to the pipe worker.
#[derive(Debug, Clone)]
pub enum UiCommand {
    FetchHistory {
        span_seconds: i64,
        from_ms: TimestampMs,
        to_ms: TimestampMs,
        resolution: HistoryResolution,
    },
    FetchSockets,
    FetchAppInsights {
        path: String,
    },
    FetchAppIcons {
        items: Vec<core_ipc::AppIconRequest>,
    },
    FindFileLocks {
        path: String,
    },
    UnlockFile {
        path: String,
        confirm: bool,
        kill: bool,
    },
    SetAppRule(Box<AppRule>),
    DeleteAppRule {
        id: String,
    },
    SetEnforcement {
        enabled: bool,
    },
    SetMonitoringPaused {
        paused: bool,
    },
    FetchProcessHistory {
        from_ms: TimestampMs,
        to_ms: TimestampMs,
    },
    CreateManualPin {
        timestamp_ms: TimestampMs,
        note: String,
    },
    DeleteManualPin {
        timestamp_ms: TimestampMs,
        note: String,
    },
    SetAlertPrefs(core_ipc::AlertPrefs),
    SetAutoRule(Box<core_ipc::AutoRule>),
    DeleteAutoRule {
        id: String,
    },
    KillProcess {
        pid: u32,
    },
    KillTree {
        pid: u32,
    },
    SuspendProcess {
        pid: u32,
    },
    ResumeProcess {
        pid: u32,
    },
    DisableApp {
        image_name: String,
    },
    EnableApp {
        image_name: String,
    },
    DisablePublisher {
        publisher: String,
    },
    EnablePublisher {
        publisher: String,
    },
    SetSamplingInterval {
        fast_ms: u32,
        ui_active: bool,
    },
    FetchServices,
    FetchProcessModules {
        pid: u32,
    },
    FetchProcessPrivileges {
        pid: u32,
    },
    FetchProcessHandles {
        pid: u32,
    },
}

/// The shared answer queue.
type SharedAnswers = Arc<Mutex<Vec<UiEvent>>>;

/// Path of `garud-daemon.exe` expected beside the running UI executable.
pub fn daemon_exe_path() -> Option<std::path::PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("garud-daemon.exe")))
}

/// Start hint for the sibling daemon. The UI never launches or elevates it, so
/// opening the window cannot trigger a UAC prompt loop.
pub fn daemon_start_hint() -> String {
    match daemon_exe_path() {
        Some(path) if path.exists() => format!("\"{}\" --console", path.display()),
        Some(path) => format!(
            "\"{}\" --console (place garud-daemon.exe in the same folder as garud-ui.exe)",
            path.display()
        ),
        None => "garud-daemon.exe --console".to_string(),
    }
}

/// Opens the Named Pipe with safe `OpenOptions`, retrying briefly on
/// `ERROR_PIPE_BUSY` (231).
fn open_pipe() -> Result<File, PipeError> {
    const MAX_ATTEMPTS: usize = 10;
    for attempt in 0..MAX_ATTEMPTS {
        match OpenOptions::new()
            .access_mode(PIPE_CLIENT_ACCESS)
            .security_qos_flags(PIPE_SQOS_FLAGS)
            .open(PIPE_NAME)
        {
            Ok(file) => return Ok(file),
            Err(err)
                if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt + 1 < MAX_ATTEMPTS =>
            {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(classify_open_error(err)),
        }
    }
    Err(PipeError::new(
        OfflineKind::Other,
        "daemon pipe remained busy",
    ))
}

/// Classifies pipe-open failures so `ERROR_ACCESS_DENIED` (5) is not reported
/// as if the daemon were not running (2).
fn classify_open_error(err: io::Error) -> PipeError {
    match err.raw_os_error() {
        Some(ERROR_ACCESS_DENIED) => PipeError::new(
            OfflineKind::AccessDenied,
            format!(
                "{PIPE_NAME} exists, but access was denied (elevation or permission mismatch): {err}"
            ),
        ),
        Some(ERROR_FILE_NOT_FOUND) | Some(ERROR_PATH_NOT_FOUND) => PipeError::new(
            OfflineKind::NotFound,
            format!("cannot open the daemon pipe: {err}"),
        ),
        _ => PipeError::new(
            OfflineKind::Other,
            format!("cannot open the daemon pipe: {err}"),
        ),
    }
}

/// Sends one framed request on the worker thread's pipe connection, opening or
/// reopening the pipe as needed.
fn send_request(pipe: &mut Option<File>, request: Request) -> Result<Response, PipeError> {
    if pipe.is_none() {
        *pipe = Some(open_pipe()?);
    }

    let file = pipe
        .as_mut()
        .ok_or_else(|| PipeError::new(OfflineKind::Other, "pipe not open"))?;
    if let Err(err) = write_frame(file, &ClientMessage::new(request)) {
        *pipe = None;
        return Err(PipeError::new(
            OfflineKind::Other,
            format!("writing to the daemon failed: {err}"),
        ));
    }

    let reply: ServerMessage = match read_frame(file) {
        Ok(message) => message,
        Err(err) => {
            *pipe = None;
            return Err(PipeError::new(
                OfflineKind::Other,
                format!("reading from the daemon failed: {err}"),
            ));
        }
    };

    check_version(reply.protocol_version)
        .map_err(|err| PipeError::new(OfflineKind::Other, format!("protocol mismatch: {err}")))?;
    Ok(reply.response)
}

fn push_events(answers: &SharedAnswers, ctx: &egui::Context, events: Vec<UiEvent>) {
    if events.is_empty() {
        return;
    }
    if let Ok(mut shared) = answers.lock() {
        shared.extend(events);
    }
    ctx.request_repaint();
}

fn run_poll_tick(pipe: &mut Option<File>, include_heavy: bool) -> Vec<UiEvent> {
    let mut events = Vec::new();
    match send_request(pipe, Request::GetSnapshot) {
        Ok(Response::Snapshot(frame)) => {
            let now_ms = frame.timestamp_ms;
            events.push(UiEvent::Snapshot(*frame));

            if include_heavy {
                if let Ok(Response::Processes(processes)) =
                    send_request(pipe, Request::ListProcesses)
                {
                    events.push(UiEvent::Processes(processes));
                }
                if let Ok(Response::ProcessSamples(samples)) =
                    send_request(pipe, Request::ListProcessSamples)
                {
                    events.push(UiEvent::ProcessSamples(samples));
                }
                if let Ok(Response::Rules(rules)) = send_request(pipe, Request::ListRules) {
                    events.push(UiEvent::Rules(*rules));
                }
                if let Ok(Response::AutoRules { rules, error }) =
                    send_request(pipe, Request::GetAutoRules)
                {
                    events.push(UiEvent::AutoRules { rules, error });
                }
                if let Ok(Response::AlertPrefs(prefs)) =
                    send_request(pipe, Request::GetAlertPrefs)
                {
                    events.push(UiEvent::AlertPrefs(prefs));
                }
                if let Ok(Response::Events(pins)) = send_request(
                    pipe,
                    Request::ListEvents {
                        from_ms: now_ms.saturating_sub(30 * 86_400 * 1000),
                        to_ms: now_ms.saturating_add(60_000),
                    },
                ) {
                    events.push(UiEvent::Events(pins));
                }
            }
        }
        Ok(Response::Error(err)) => events.push(UiEvent::Error(PipeError::new(
            OfflineKind::Other,
            err.message,
        ))),
        Ok(_) => events.push(UiEvent::Error(PipeError::new(
            OfflineKind::Other,
            "the daemon returned an unexpected snapshot response",
        ))),
        Err(err) => events.push(UiEvent::Error(err)),
    }
    events
}

fn handle_command(pipe: &mut Option<File>, cmd: UiCommand) -> Vec<UiEvent> {
    match cmd {
        UiCommand::FetchHistory {
            span_seconds,
            from_ms,
            to_ms,
            resolution,
        } => match send_request(
            pipe,
            Request::GetHistory {
                from_ms,
                to_ms,
                resolution,
            },
        ) {
            Ok(Response::History(frames)) => vec![UiEvent::History {
                span_seconds,
                frames,
            }],
            Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
            Ok(_) => vec![],
            Err(err) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
        },
        UiCommand::FetchSockets => match send_request(pipe, Request::ListSockets) {
            Ok(Response::Sockets(sockets)) => vec![UiEvent::Sockets(sockets)],
            Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
            Ok(_) => vec![],
            Err(err) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
        },
        UiCommand::FetchAppInsights { path } => {
            match send_request(pipe, Request::GetAppInsights { path }) {
                Ok(Response::AppInsights(insight)) => vec![UiEvent::AppInsights(*insight)],
                Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
                Ok(_) => vec![],
                Err(err) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
            }
        }
        UiCommand::FetchAppIcons { items } => {
            if items.is_empty() {
                return Vec::new();
            }
            match send_request(pipe, Request::GetAppIcons { items }) {
                Ok(Response::AppIcons(batch)) => vec![UiEvent::AppIcons(batch)],
                _ => Vec::new(),
            }
        }
        UiCommand::FindFileLocks { path } => {
            match send_request(pipe, Request::FindFileLocks { path: path.clone() }) {
                Ok(Response::FileLocks(locks)) => vec![UiEvent::FileLocks { path, locks }],
                Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
                Ok(_) => vec![],
                Err(err) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
            }
        }
        UiCommand::UnlockFile {
            path,
            confirm,
            kill,
        } => map_action_response(
            pipe,
            Request::UnlockFile {
                path,
                confirm,
                kill,
            },
            "File handles released",
        ),
        UiCommand::SetAppRule(rule) => {
            let mut out = map_action_response(pipe, Request::SetAppRule(rule), "Firewall rule saved");
            if let Ok(Response::Rules(rules)) = send_request(pipe, Request::ListRules) {
                out.push(UiEvent::Rules(*rules));
            }
            out
        }
        UiCommand::DeleteAppRule { id } => {
            let mut out =
                map_action_response(pipe, Request::DeleteAppRule { id }, "Firewall rule removed");
            if let Ok(Response::Rules(rules)) = send_request(pipe, Request::ListRules) {
                out.push(UiEvent::Rules(*rules));
            }
            out
        }
        UiCommand::SetEnforcement { enabled } => {
            match send_request(pipe, Request::SetEnforcement { enabled }) {
                Ok(Response::Ok) => vec![UiEvent::EnforcementChanged {
                    enabled,
                    error: None,
                }],
                Ok(Response::Error(err)) => vec![UiEvent::EnforcementChanged {
                    enabled,
                    error: Some(err.message),
                }],
                Ok(_) => vec![UiEvent::EnforcementChanged {
                    enabled,
                    error: Some("unexpected response from daemon".to_string()),
                }],
                Err(err) => vec![UiEvent::EnforcementChanged {
                    enabled,
                    error: Some(err.message),
                }],
            }
        }
        UiCommand::FetchProcessHistory { from_ms, to_ms } => {
            match send_request(pipe, Request::ListProcessHistory { from_ms, to_ms }) {
                Ok(Response::Processes(processes)) => vec![UiEvent::ProcessHistory {
                    from_ms,
                    to_ms,
                    processes,
                }],
                Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
                Ok(_) => vec![],
                Err(err) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
            }
        }
        UiCommand::CreateManualPin { timestamp_ms, note } => {
            let mut out = map_action_response(
                pipe,
                Request::CreateManualPin { timestamp_ms, note },
                "Timeline pin saved",
            );
            let from_ms = timestamp_ms.saturating_sub(30 * 86_400 * 1000);
            let to_ms = timestamp_ms.saturating_add(86_400 * 1000);
            if let Ok(Response::Events(events)) =
                send_request(pipe, Request::ListEvents { from_ms, to_ms })
            {
                out.push(UiEvent::Events(events));
            }
            out
        }
        UiCommand::DeleteManualPin { timestamp_ms, note } => {
            let mut out = map_action_response(
                pipe,
                Request::DeleteManualPin { timestamp_ms, note },
                "Timeline pin deleted",
            );
            let from_ms = timestamp_ms.saturating_sub(30 * 86_400 * 1000);
            let to_ms = timestamp_ms.saturating_add(86_400 * 1000);
            if let Ok(Response::Events(events)) =
                send_request(pipe, Request::ListEvents { from_ms, to_ms })
            {
                out.push(UiEvent::Events(events));
            }
            out
        }
        UiCommand::SetAlertPrefs(prefs) => match send_request(pipe, Request::SetAlertPrefs(prefs)) {
            Ok(Response::AlertPrefs(saved)) => vec![
                UiEvent::AlertPrefs(saved),
                UiEvent::ActionResult {
                    message: "Alert preferences saved".to_string(),
                    is_error: false,
                },
            ],
            Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
            Err(err) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
            Ok(_) => vec![],
        },
        UiCommand::SetAutoRule(rule) => match send_request(pipe, Request::SetAutoRule(rule)) {
            Ok(Response::AutoRules { rules, error }) => vec![
                UiEvent::AutoRules { rules, error },
                UiEvent::ActionResult {
                    message: "Performance rule saved".to_string(),
                    is_error: false,
                },
            ],
            Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
            Err(err) => vec![UiEvent::ActionResult {
                message: err.message,
                is_error: true,
            }],
            Ok(_) => vec![],
        },
        UiCommand::DeleteAutoRule { id } => {
            match send_request(pipe, Request::DeleteAutoRule { id }) {
                Ok(Response::AutoRules { rules, error }) => vec![
                    UiEvent::AutoRules { rules, error },
                    UiEvent::ActionResult {
                        message: "Performance rule removed".to_string(),
                        is_error: false,
                    },
                ],
                Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
                Err(err) => vec![UiEvent::ActionResult {
                    message: err.message,
                    is_error: true,
                }],
                Ok(_) => vec![],
            }
        }
        UiCommand::KillProcess { pid } => map_action_response(
            pipe,
            Request::KillProcess { pid },
            &format!("Killed PID {pid}"),
        ),
        UiCommand::KillTree { pid } => map_action_response(
            pipe,
            Request::KillTree { pid },
            &format!("Killed process tree for PID {pid}"),
        ),
        UiCommand::SuspendProcess { pid } => map_action_response(
            pipe,
            Request::SuspendProcess { pid },
            &format!("Suspended PID {pid}"),
        ),
        UiCommand::ResumeProcess { pid } => map_action_response(
            pipe,
            Request::ResumeProcess { pid },
            &format!("Resumed PID {pid}"),
        ),
        UiCommand::DisableApp { image_name } => map_action_response(
            pipe,
            Request::DisableApp {
                image_name: image_name.clone(),
            },
            &format!("Disabled app {image_name}"),
        ),
        UiCommand::EnableApp { image_name } => map_action_response(
            pipe,
            Request::EnableApp {
                image_name: image_name.clone(),
            },
            &format!("Enabled app {image_name}"),
        ),
        UiCommand::DisablePublisher { publisher } => map_action_response(
            pipe,
            Request::DisablePublisher {
                publisher: publisher.clone(),
            },
            &format!("Disabled publisher {publisher}"),
        ),
        UiCommand::EnablePublisher { publisher } => map_action_response(
            pipe,
            Request::EnablePublisher {
                publisher: publisher.clone(),
            },
            &format!("Enabled publisher {publisher}"),
        ),
        UiCommand::SetMonitoringPaused { paused } => map_action_response(
            pipe,
            Request::SetMonitoringPaused { paused },
            if paused {
                "Monitoring paused"
            } else {
                "Monitoring resumed"
            },
        ),
        UiCommand::SetSamplingInterval { fast_ms, ui_active } => {
            let _ = send_request(pipe, Request::SetSamplingInterval { fast_ms, ui_active });
            Vec::new()
        }
        UiCommand::FetchServices => match send_request(pipe, Request::ListServices) {
            Ok(Response::Services(services)) => vec![UiEvent::Services(services)],
            Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                message: format!("Services: {}", err.message),
                is_error: true,
            }],
            Err(err) => vec![UiEvent::Error(err)],
            _ => Vec::new(),
        },
        UiCommand::FetchProcessModules { pid } => {
            match send_request(pipe, Request::ListProcessModules { pid }) {
                Ok(Response::ProcessModules(modules)) => {
                    vec![UiEvent::ProcessModules { pid, modules }]
                }
                Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                    message: format!("Modules: {}", err.message),
                    is_error: true,
                }],
                Err(err) => vec![UiEvent::Error(err)],
                _ => Vec::new(),
            }
        }
        UiCommand::FetchProcessPrivileges { pid } => {
            match send_request(pipe, Request::ListProcessPrivileges { pid }) {
                Ok(Response::ProcessPrivileges(privileges)) => {
                    vec![UiEvent::ProcessPrivileges { pid, privileges }]
                }
                Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                    message: format!("Privileges: {}", err.message),
                    is_error: true,
                }],
                Err(err) => vec![UiEvent::Error(err)],
                _ => Vec::new(),
            }
        }
        UiCommand::FetchProcessHandles { pid } => {
            match send_request(pipe, Request::ListProcessHandles { pid }) {
                Ok(Response::ProcessHandles(handles)) => {
                    vec![UiEvent::ProcessHandles { pid, handles }]
                }
                Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
                    message: format!("Handles: {}", err.message),
                    is_error: true,
                }],
                Err(err) => vec![UiEvent::Error(err)],
                _ => Vec::new(),
            }
        }
    }
}

fn map_action_response(
    pipe: &mut Option<File>,
    request: Request,
    ok_message: &str,
) -> Vec<UiEvent> {
    match send_request(pipe, request) {
        Ok(Response::Ok) => vec![UiEvent::ActionResult {
            message: ok_message.to_string(),
            is_error: false,
        }],
        Ok(Response::Partial(refused)) => vec![UiEvent::ActionResult {
            message: format!(
                "{ok_message} (partial — refused protected targets: {})",
                refused.join(", ")
            ),
            is_error: false,
        }],
        Ok(Response::Error(err)) => vec![UiEvent::ActionResult {
            message: err.message,
            is_error: true,
        }],
        Ok(_) => vec![],
        Err(err) => vec![UiEvent::ActionResult {
            message: err.message,
            is_error: true,
        }],
    }
}

/// A background thread that polls the daemon (fast aggregate snapshots at
/// 250ms/500ms/1s when active, heavy process lists at 1s/2s) and executes
/// on-demand commands without blocking the UI thread.
pub struct Background {
    answers: SharedAnswers,
    tx: Sender<UiCommand>,
    fast_ms: Arc<AtomicU32>,
    ui_active: Arc<AtomicBool>,
    last_sent: Mutex<(u32, bool, Instant)>,
}

impl Background {
    /// Starts the worker thread. A daemon that is not running is not an error.
    pub fn start(ctx: egui::Context) -> Self {
        let answers: SharedAnswers = Arc::new(Mutex::new(Vec::new()));
        let answers_for_thread = Arc::clone(&answers);
        let (tx, rx) = mpsc::channel::<UiCommand>();
        let fast_ms = Arc::new(AtomicU32::new(500));
        let ui_active = Arc::new(AtomicBool::new(true));
        let fast_for_thread = Arc::clone(&fast_ms);
        let active_for_thread = Arc::clone(&ui_active);

        std::thread::spawn(move || {
            let mut pipe: Option<File> = None;
            let mut next_poll = Instant::now();
            let mut last_heavy = Instant::now() - Duration::from_secs(10);

            loop {
                let wait = next_poll.saturating_duration_since(Instant::now());
                match rx.recv_timeout(wait) {
                    Ok(cmd) => {
                        let events = handle_command(&mut pipe, cmd);
                        push_events(&answers_for_thread, &ctx, events);
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        let active = active_for_thread.load(Ordering::Relaxed);
                        let fast_interval = if active {
                            Duration::from_millis(u64::from(
                                fast_for_thread.load(Ordering::Relaxed).clamp(250, 1000),
                            ))
                        } else {
                            Duration::from_secs(1)
                        };
                        let heavy_interval = if active {
                            Duration::from_secs(1)
                        } else {
                            Duration::from_secs(2)
                        };
                        let include_heavy = last_heavy.elapsed() >= heavy_interval;
                        let events = run_poll_tick(&mut pipe, include_heavy);
                        if include_heavy {
                            last_heavy = Instant::now();
                        }
                        push_events(&answers_for_thread, &ctx, events);
                        next_poll = Instant::now() + fast_interval;
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        });

        Self {
            answers,
            tx,
            fast_ms,
            ui_active,
            last_sent: Mutex::new((500, false, Instant::now() - Duration::from_secs(10))),
        }
    }

    /// Updates sampling cadence and notifies the daemon on changes or 2s heartbeat.
    pub fn set_sampling_state(&self, fast_ms: u32, ui_active: bool) {
        self.fast_ms.store(fast_ms, Ordering::Relaxed);
        self.ui_active.store(ui_active, Ordering::Relaxed);
        if let Ok(mut guard) = self.last_sent.lock() {
            let changed = guard.0 != fast_ms || guard.1 != ui_active;
            let heartbeat = ui_active && guard.2.elapsed() >= Duration::from_secs(2);
            if changed || heartbeat {
                *guard = (fast_ms, ui_active, Instant::now());
                let _ = self
                    .tx
                    .send(UiCommand::SetSamplingInterval { fast_ms, ui_active });
            }
        }
    }

    /// Queues an on-demand command on the background worker.
    pub fn send(&self, cmd: UiCommand) {
        let _ = self.tx.send(cmd);
    }

    /// Takes everything the background thread has produced.
    pub fn take(&self) -> Vec<UiEvent> {
        let mut shared = match self.answers.lock() {
            Ok(value) => value,
            Err(_) => return Vec::new(),
        };
        shared.drain(..).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_denied_is_not_reported_as_pipe_not_found() {
        let denied = classify_open_error(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED));
        assert_eq!(denied.kind, OfflineKind::AccessDenied);
        assert!(denied.message.contains("access was denied"), "{}", denied.message);

        let missing = classify_open_error(io::Error::from_raw_os_error(ERROR_FILE_NOT_FOUND));
        assert_eq!(missing.kind, OfflineKind::NotFound);
    }
}
