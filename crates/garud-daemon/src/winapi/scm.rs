//! Windows Service Control Manager (SCM) FFI for `GarudService`.
//!
//! Covers:
//! - Service runtime dispatch (`StartServiceCtrlDispatcherW`,
//!   `RegisterServiceCtrlHandlerExW`, `SetServiceStatus`).
//! - Service lifecycle management (`--install-service`, `--uninstall-service`,
//!   `--start-service`, `--stop-service`) running as `LocalSystem` with
//!   auto-start and bounded restart failure recovery.
//!
//! Zero `.unwrap()` in runtime paths. Every `SC_HANDLE` is released via `ScHandle`.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CALL_NOT_IMPLEMENTED, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS,
    ERROR_SERVICE_NOT_ACTIVE, NO_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, CloseServiceHandle, ControlService, CreateServiceW, DeleteService,
    OpenSCManagerW, OpenServiceW, QueryServiceStatus, RegisterServiceCtrlHandlerExW,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW, SC_ACTION, SC_ACTION_NONE,
    SC_ACTION_RESTART, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR_NORMAL,
    SERVICE_FAILURE_ACTIONSW, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP, SERVICE_STOPPED,
    SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

const WAIT_HINT_MS: u32 = 10_000;
const STATUS_WAIT_TIMEOUT: Duration = Duration::from_secs(15);
const FAILURE_RESET_PERIOD_SECS: u32 = 86_400; // 24 hours

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned SCM or service handle closed exactly once.
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_win32_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

fn format_scm_error(action: &str, code: u32) -> String {
    let detail = match code {
        ERROR_ACCESS_DENIED => {
            "access denied — run this command from an elevated Administrator prompt".to_string()
        }
        ERROR_SERVICE_DOES_NOT_EXIST => {
            "service is not installed (run with --install-service first)".to_string()
        }
        ERROR_SERVICE_EXISTS => {
            "service is already installed (run with --uninstall-service first)".to_string()
        }
        ERROR_SERVICE_ALREADY_RUNNING => "service is already running".to_string(),
        ERROR_SERVICE_NOT_ACTIVE => "service is not running".to_string(),
        ERROR_FAILED_SERVICE_CONTROLLER_CONNECT => {
            "not started by the Windows Service Control Manager (use --console for interactive mode)"
                .to_string()
        }
        _ => std::io::Error::from_raw_os_error(code as i32).to_string(),
    };
    format!("{action} failed (win32 error {code}): {detail}")
}

/// Quotes the executable path so spaces in portable folder locations work in SCM.
pub fn format_service_binary_path(exe_path: &Path) -> String {
    let raw = exe_path.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"');
    format!("\"{trimmed}\"")
}

/// Thread-safe handle used by the daemon engine to report lifecycle transitions
/// back to the Windows Service Control Manager.
pub struct ServiceReporter {
    status_handle: AtomicUsize,
    current_state: AtomicU32,
    controls_accepted: AtomicU32,
    checkpoint: AtomicU32,
    stop_requested: AtomicBool,
    on_stop: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl ServiceReporter {
    fn new() -> Self {
        Self {
            status_handle: AtomicUsize::new(0),
            current_state: AtomicU32::new(SERVICE_STOPPED),
            controls_accepted: AtomicU32::new(0),
            checkpoint: AtomicU32::new(0),
            stop_requested: AtomicBool::new(false),
            on_stop: Mutex::new(None),
        }
    }

    /// Registers the callback invoked when SCM sends `STOP` or `SHUTDOWN`.
    /// Returns `true` (and invokes `on_stop` immediately) if a stop request
    /// already arrived before registration.
    pub fn attach_stop_callback(&self, on_stop: impl Fn() + Send + Sync + 'static) -> bool {
        let already_stopping = self.stop_requested.load(Ordering::Acquire);
        if already_stopping {
            on_stop();
        }
        if let Ok(mut guard) = self.on_stop.lock() {
            *guard = Some(Box::new(on_stop));
        }
        already_stopping
    }

    #[cfg(test)]
    pub fn is_stop_requested(&self) -> bool {
        self.stop_requested.load(Ordering::Acquire)
    }

    pub fn report_start_pending(&self) {
        let cp = self.checkpoint.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        self.set_status(SERVICE_START_PENDING, 0, NO_ERROR, cp, WAIT_HINT_MS);
    }

    pub fn report_running(&self) {
        self.checkpoint.store(0, Ordering::Relaxed);
        self.set_status(
            SERVICE_RUNNING,
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
            NO_ERROR,
            0,
            0,
        );
    }

    pub fn report_stop_pending(&self) {
        let cp = self.checkpoint.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
        self.set_status(SERVICE_STOP_PENDING, 0, NO_ERROR, cp, WAIT_HINT_MS);
    }

    pub fn report_stopped(&self, win32_exit_code: u32) {
        self.checkpoint.store(0, Ordering::Relaxed);
        self.set_status(SERVICE_STOPPED, 0, win32_exit_code, 0, 0);
    }

    fn request_stop(&self) {
        self.stop_requested.store(true, Ordering::Release);
        if let Ok(guard) = self.on_stop.lock() {
            if let Some(cb) = guard.as_ref() {
                cb();
            }
        }
        self.report_stop_pending();
    }

    fn re_report_current(&self) {
        let state = self.current_state.load(Ordering::Acquire);
        let accepted = self.controls_accepted.load(Ordering::Acquire);
        let cp = self.checkpoint.load(Ordering::Acquire);
        let wait_hint = if state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING {
            WAIT_HINT_MS
        } else {
            0
        };
        self.set_status(state, accepted, NO_ERROR, cp, wait_hint);
    }

    fn set_status(
        &self,
        state: u32,
        accepted: u32,
        win32_exit_code: u32,
        checkpoint: u32,
        wait_hint: u32,
    ) {
        let handle = self.status_handle.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;
        self.current_state.store(state, Ordering::Release);
        self.controls_accepted.store(accepted, Ordering::Release);
        if handle.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: win32_exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: checkpoint,
            dwWaitHint: wait_hint,
        };
        // SAFETY: `handle` came from `RegisterServiceCtrlHandlerExW` and `status` is valid.
        unsafe {
            SetServiceStatus(handle, &status);
        }
    }
}

type ServiceEntryFn = Box<dyn FnOnce(&ServiceReporter) -> u32 + Send>;

struct DispatchSlot {
    service_name: String,
    entry: Option<ServiceEntryFn>,
    reporter: Arc<ServiceReporter>,
}

// Windows `LPSERVICE_MAIN_FUNCTIONW` carries no user context pointer, so the
// single process-wide dispatcher hands off through a `OnceLock<Mutex<_>>`.
static DISPATCH_SLOT: OnceLock<Mutex<Option<DispatchSlot>>> = OnceLock::new();

fn dispatch_slot() -> &'static Mutex<Option<DispatchSlot>> {
    DISPATCH_SLOT.get_or_init(|| Mutex::new(None))
}

unsafe extern "system" fn service_ctrl_handler(
    dw_control: u32,
    _dw_event_type: u32,
    _lp_event_data: *mut c_void,
    lp_context: *mut c_void,
) -> u32 {
    if lp_context.is_null() {
        return NO_ERROR;
    }
    // SAFETY: `lp_context` points to `ServiceReporter` owned by the `Arc` kept
    // alive across the entire `StartServiceCtrlDispatcherW` call.
    let reporter = unsafe { &*(lp_context as *const ServiceReporter) };
    match dw_control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            reporter.request_stop();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => {
            reporter.re_report_current();
            NO_ERROR
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(
    _num_args: u32,
    _args: *mut windows_sys::core::PWSTR,
) {
    let taken = match dispatch_slot().lock() {
        Ok(mut guard) => guard.take(),
        Err(_) => None,
    };
    let Some(slot) = taken else {
        return;
    };
    let Some(entry) = slot.entry else {
        return;
    };

    let reporter = slot.reporter;
    let wide_name = to_wide_nul(&slot.service_name);
    let ctx_ptr = Arc::as_ptr(&reporter) as *const c_void;

    // SAFETY: `wide_name` is NUL-terminated; `ctx_ptr` remains valid until
    // `service_main` returns `SERVICE_STOPPED` below.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(wide_name.as_ptr(), Some(service_ctrl_handler), ctx_ptr)
    };
    if handle.is_null() {
        return;
    }
    reporter.status_handle.store(handle as usize, Ordering::Release);
    reporter.report_start_pending();

    let exit_code = entry(&reporter);
    reporter.report_stopped(exit_code);
}

/// Connects this process to the Windows Service Control Manager and runs `entry`
/// on the SCM service thread. Returns `Err` if the process was not launched by SCM.
pub fn run_service_dispatcher(
    service_name: &str,
    entry: impl FnOnce(&ServiceReporter) -> u32 + Send + 'static,
) -> Result<(), String> {
    let reporter = Arc::new(ServiceReporter::new());
    let slot = DispatchSlot {
        service_name: service_name.to_string(),
        entry: Some(Box::new(entry)),
        reporter: Arc::clone(&reporter),
    };
    match dispatch_slot().lock() {
        Ok(mut guard) => *guard = Some(slot),
        Err(_) => return Err("service dispatch state is poisoned".to_string()),
    }

    let mut wide_name = to_wide_nul(service_name);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: wide_name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: ptr::null_mut(),
            lpServiceProc: None,
        },
    ];

    // SAFETY: `table` is NULL-terminated and `wide_name` stays alive until
    // `StartServiceCtrlDispatcherW` returns.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        let code = last_win32_error();
        if let Ok(mut guard) = dispatch_slot().lock() {
            *guard = None;
        }
        return Err(format_scm_error("StartServiceCtrlDispatcherW", code));
    }
    // Keep `reporter` alive until dispatcher unwind completes.
    drop(reporter);
    Ok(())
}

fn open_scm(desired_access: u32) -> Result<ScHandle, String> {
    // SAFETY: null machine/database opens the local active SCM database.
    let handle = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), desired_access) };
    if handle.is_null() {
        return Err(format_scm_error("OpenSCManagerW", last_win32_error()));
    }
    Ok(ScHandle(handle))
}

fn open_service(scm: &ScHandle, service_name: &str, desired_access: u32) -> Result<ScHandle, String> {
    let wide = to_wide_nul(service_name);
    // SAFETY: `scm.0` is live and `wide` is NUL-terminated.
    let handle = unsafe { OpenServiceW(scm.0, wide.as_ptr(), desired_access) };
    if handle.is_null() {
        return Err(format_scm_error("OpenServiceW", last_win32_error()));
    }
    Ok(ScHandle(handle))
}

fn query_status(service: &ScHandle) -> Result<SERVICE_STATUS, String> {
    let mut status = SERVICE_STATUS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: `service.0` is live and `status` is a valid out pointer.
    let ok = unsafe { QueryServiceStatus(service.0, &mut status) };
    if ok == 0 {
        return Err(format_scm_error("QueryServiceStatus", last_win32_error()));
    }
    Ok(status)
}

fn wait_for_state(service: &ScHandle, target: u32, timeout: Duration) -> Result<SERVICE_STATUS, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let status = query_status(service)?;
        if status.dwCurrentState == target {
            return Ok(status);
        }
        if target == SERVICE_RUNNING && status.dwCurrentState == SERVICE_STOPPED {
            return Err(format!(
                "service stopped unexpectedly while starting (win32 exit code {})",
                status.dwWin32ExitCode
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for service state {target} (current state {})",
                status.dwCurrentState
            ));
        }
        thread::sleep(Duration::from_millis(150));
    }
}

/// Installs `service_name` as an auto-start `LocalSystem` service pointing at
/// `exe_path`, with description and bounded restart failure recovery.
pub fn install_service(
    service_name: &str,
    display_name: &str,
    description: &str,
    exe_path: &Path,
) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let name_w = to_wide_nul(service_name);
    let display_w = to_wide_nul(display_name);
    let bin_path = format_service_binary_path(exe_path);
    let bin_w = to_wide_nul(&bin_path);

    let desired_access = SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS | SERVICE_START | SERVICE_STOP | DELETE;
    // SAFETY: all wide strings are NUL-terminated and live across `CreateServiceW`.
    // Passing null `lpServiceStartName` and `lpPassword` selects `LocalSystem`.
    let raw = unsafe {
        CreateServiceW(
            scm.0,
            name_w.as_ptr(),
            display_w.as_ptr(),
            desired_access,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_w.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if raw.is_null() {
        return Err(format_scm_error("CreateServiceW", last_win32_error()));
    }
    let service = ScHandle(raw);

    let mut desc_w = to_wide_nul(description);
    let desc = SERVICE_DESCRIPTIONW {
        lpDescription: desc_w.as_mut_ptr(),
    };
    // SAFETY: `service.0` is live and `desc_w` stays live across `ChangeServiceConfig2W`.
    let ok = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_DESCRIPTION,
            (&desc as *const SERVICE_DESCRIPTIONW).cast::<c_void>(),
        )
    };
    if ok == 0 {
        return Err(format_scm_error(
            "ChangeServiceConfig2W(description)",
            last_win32_error(),
        ));
    }

    // Sane bounded restart recovery: 5s -> 15s -> 60s -> stop retrying until reset (24h).
    let mut actions = [
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 5_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 15_000,
        },
        SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: 60_000,
        },
        SC_ACTION {
            Type: SC_ACTION_NONE,
            Delay: 0,
        },
    ];
    let failure_actions = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: FAILURE_RESET_PERIOD_SECS,
        lpRebootMsg: ptr::null_mut(),
        lpCommand: ptr::null_mut(),
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: `service.0` is live and `actions` outlives `ChangeServiceConfig2W`.
    let ok = unsafe {
        ChangeServiceConfig2W(
            service.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&failure_actions as *const SERVICE_FAILURE_ACTIONSW).cast::<c_void>(),
        )
    };
    if ok == 0 {
        return Err(format_scm_error(
            "ChangeServiceConfig2W(failure actions)",
            last_win32_error(),
        ));
    }

    Ok(())
}

/// Stops the service if running, then deletes its SCM registration.
pub fn uninstall_service(service_name: &str) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, service_name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE)?;

    if let Ok(status) = query_status(&service) {
        if status.dwCurrentState != SERVICE_STOPPED {
            let mut next_status = status;
            // SAFETY: `service.0` is live and `next_status` is a valid out pointer.
            unsafe {
                ControlService(service.0, SERVICE_CONTROL_STOP, &mut next_status);
            }
            let _ = wait_for_state(&service, SERVICE_STOPPED, STATUS_WAIT_TIMEOUT);
        }
    }

    // SAFETY: `service.0` was opened with `DELETE` access.
    let ok = unsafe { DeleteService(service.0) };
    if ok == 0 {
        return Err(format_scm_error("DeleteService", last_win32_error()));
    }
    Ok(())
}

/// Starts `service_name` and waits briefly until SCM reports `SERVICE_RUNNING`.
pub fn start_service(service_name: &str) -> Result<bool, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, service_name, SERVICE_START | SERVICE_QUERY_STATUS)?;

    // SAFETY: `service.0` was opened with `SERVICE_START` and takes no arguments.
    let ok = unsafe { StartServiceW(service.0, 0, ptr::null()) };
    if ok == 0 {
        let code = last_win32_error();
        if code == ERROR_SERVICE_ALREADY_RUNNING {
            return Ok(false);
        }
        return Err(format_scm_error("StartServiceW", code));
    }
    wait_for_state(&service, SERVICE_RUNNING, STATUS_WAIT_TIMEOUT)?;
    Ok(true)
}

/// Sends `SERVICE_CONTROL_STOP` and waits briefly until SCM reports `SERVICE_STOPPED`.
pub fn stop_service(service_name: &str) -> Result<bool, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let service = open_service(&scm, service_name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;

    let mut status = SERVICE_STATUS {
        dwServiceType: 0,
        dwCurrentState: 0,
        dwControlsAccepted: 0,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: `service.0` was opened with `SERVICE_STOP` and `status` is valid.
    let ok = unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) };
    if ok == 0 {
        let code = last_win32_error();
        if code == ERROR_SERVICE_NOT_ACTIVE {
            return Ok(false);
        }
        return Err(format_scm_error("ControlService(STOP)", code));
    }
    wait_for_state(&service, SERVICE_STOPPED, STATUS_WAIT_TIMEOUT)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_path_is_quoted_cleanly_even_with_spaces() {
        let p = Path::new(r"D:\Portable Apps\Garud\garud-daemon.exe");
        assert_eq!(
            format_service_binary_path(p),
            r#""D:\Portable Apps\Garud\garud-daemon.exe""#
        );
    }

    #[test]
    fn reporter_latches_stop_before_and_after_shutdown_attachment() {
        let reporter = ServiceReporter::new();
        reporter.request_stop();
        assert!(reporter.is_stop_requested());

        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_cb = Arc::clone(&shutdown);
        let already = reporter.attach_stop_callback(move || {
            shutdown_cb.store(true, Ordering::Relaxed);
        });
        assert!(already);
        assert!(shutdown.load(Ordering::Relaxed));

        let reporter2 = ServiceReporter::new();
        let shutdown2 = Arc::new(AtomicBool::new(false));
        let shutdown2_cb = Arc::clone(&shutdown2);
        assert!(!reporter2.attach_stop_callback(move || {
            shutdown2_cb.store(true, Ordering::Relaxed);
        }));
        assert!(!shutdown2.load(Ordering::Relaxed));
        reporter2.request_stop();
        assert!(shutdown2.load(Ordering::Relaxed));
    }
}
