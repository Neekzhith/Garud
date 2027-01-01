//! Safe Named Pipe client shared by every `garud` CLI command.
//!
//! Opens `\\.\pipe\garud_ipc` with `std::fs::OpenOptions`, so the crate stays
//! free of `unsafe` code and never opens the daemon database directly.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Duration;

use core_ipc::{
    check_version, read_frame, write_frame, ClientMessage, IpcError, Request, Response,
    ServerMessage, PIPE_NAME,
};

/// Win32 `ERROR_PIPE_BUSY`: all pipe instances are busy.
const ERROR_PIPE_BUSY: i32 = 231;

/// Win32 `ERROR_ACCESS_DENIED`: the pipe exists but this caller was denied.
const ERROR_ACCESS_DENIED: i32 = 5;

/// Pipe rights requested by the CLI: read/write data without
/// `FILE_CREATE_PIPE_INSTANCE` (0x0004). `OpenOptions::read(true).write(true)`
/// asks for `GENERIC_WRITE`, which expands to include that bit on a named pipe
/// and is denied to non-elevated clients by the daemon's DACL.
const PIPE_CLIENT_ACCESS: u32 = 0x0012_019B;

/// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: lets the server inspect
/// client identity without granting impersonation rights.
const PIPE_SQOS_FLAGS: u32 = 0x0010_0000 | 0x0001_0000;

/// A failure from one CLI command.
#[derive(Debug)]
pub enum CliError {
    /// The daemon is not reachable on the Named Pipe.
    Offline(String),
    /// The daemon pipe exists but access was denied (`ERROR_ACCESS_DENIED`).
    AccessDenied(String),
    /// The daemon answered with an explicit `IpcError`.
    Ipc(IpcError),
    /// The command line was malformed.
    Usage(String),
    /// The daemon answered with an unexpected response kind.
    Unexpected(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Offline(message) => write!(f, "{message}"),
            CliError::AccessDenied(message) => write!(f, "{message}"),
            CliError::Ipc(err) => write!(f, "{err}"),
            CliError::Usage(message) => write!(f, "{message}"),
            CliError::Unexpected(message) => write!(f, "unexpected daemon response: {message}"),
        }
    }
}

impl std::error::Error for CliError {}

impl CliError {
    /// Prints a clear, actionable error to stderr.
    pub fn report(&self) {
        match self {
            CliError::Offline(message) => {
                eprintln!("Garud daemon is not running: {message}");
                eprintln!("Start it from the same portable folder with: {}", daemon_start_command());
            }
            CliError::AccessDenied(message) => {
                eprintln!("Garud daemon pipe exists, but access was denied: {message}");
                eprintln!(
                    "The daemon may be running elevated or under another account. Run the daemon and CLI from the same portable folder under the same account, or check the pipe permissions."
                );
            }
            CliError::Ipc(err) => {
                eprintln!("Garud daemon refused the request: {err}");
            }
            CliError::Usage(message) => {
                eprintln!("{message}");
            }
            CliError::Unexpected(message) => {
                eprintln!("Garud daemon returned an unexpected response: {message}");
            }
        }
    }
}

/// Resolves `garud-daemon.exe` beside the running CLI executable.
///
/// No drive letter or install directory is hardcoded, so the portable folder
/// can be moved anywhere.
pub fn daemon_exe_path() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|dir| dir.join("garud-daemon.exe")))
}

/// Start command printed when the daemon is not reachable.
pub fn daemon_start_command() -> String {
    match daemon_exe_path() {
        Some(path) if path.exists() => format!("\"{}\" --console", path.display()),
        Some(path) => format!(
            "\"{}\" --console (place garud-daemon.exe beside garud.exe)",
            path.display()
        ),
        None => "garud-daemon.exe --console".to_string(),
    }
}

/// One reusable connection to the daemon pipe.
pub struct PipeClient {
    pipe: Option<File>,
}

impl PipeClient {
    pub fn new() -> Self {
        Self { pipe: None }
    }

    /// Sends one request and waits for one response.
    pub fn send(&mut self, request: Request) -> Result<Response, CliError> {
        if self.pipe.is_none() {
            self.pipe = Some(open_pipe()?);
        }
        let file = match self.pipe.as_mut() {
            Some(file) => file,
            None => return Err(CliError::Offline("pipe connection is not open".to_string())),
        };

        if let Err(err) = write_frame(file, &ClientMessage::new(request)) {
            self.pipe = None;
            return Err(CliError::Offline(format!(
                "writing to {PIPE_NAME} failed: {err}"
            )));
        }
        let reply: ServerMessage = match read_frame(file) {
            Ok(message) => message,
            Err(err) => {
                self.pipe = None;
                return Err(CliError::Offline(format!(
                    "reading from {PIPE_NAME} failed: {err}"
                )));
            }
        };
        check_version(reply.protocol_version).map_err(CliError::Ipc)?;
        match reply.response {
            Response::Error(err) => Err(CliError::Ipc(err)),
            other => Ok(other),
        }
    }
}

/// Opens the Named Pipe with safe `OpenOptions`, retrying briefly on
/// `ERROR_PIPE_BUSY` (231).
fn open_pipe() -> Result<File, CliError> {
    const MAX_ATTEMPTS: usize = 10;
    let mut last_error = None;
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
                last_error = Some(err);
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(err) => return Err(classify_open_error(err)),
        }
    }
    Err(CliError::Offline(format!(
        "{PIPE_NAME} remained busy: {}",
        last_error
            .map(|err| err.to_string())
            .unwrap_or_else(|| "pipe busy".to_string())
    )))
}

/// Classifies pipe-open failures so `ERROR_ACCESS_DENIED` (5) is not reported
/// as if the daemon were not running.
fn classify_open_error(err: io::Error) -> CliError {
    if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) {
        CliError::AccessDenied(format!(
            "{PIPE_NAME} exists, but access was denied (elevation or permission mismatch): {err}"
        ))
    } else {
        CliError::Offline(format!("cannot open {PIPE_NAME}: {err}"))
    }
}

/// Names the response kind for clear unexpected-response errors.
pub fn response_kind(response: &Response) -> &'static str {
    match response {
        Response::Pong { .. } => "Pong",
        Response::Snapshot(_) => "Snapshot",
        Response::Processes(_) => "Processes",
        Response::ProcessSamples(_) => "ProcessSamples",
        Response::Sockets(_) => "Sockets",
        Response::Rules(_) => "Rules",
        Response::Audit(_) => "Audit",
        Response::Events(_) => "Events",
        Response::AutoRules { .. } => "AutoRules",
        Response::FileLocks(_) => "FileLocks",
        Response::AppInsights(_) => "AppInsights",
        Response::AppIcons(_) => "AppIcons",
        Response::Services(_) => "Services",
        Response::ProcessModules(_) => "ProcessModules",
        Response::ProcessPrivileges(_) => "ProcessPrivileges",
        Response::ProcessHandles(_) => "ProcessHandles",
        Response::AlertPrefs(_) => "AlertPrefs",
        Response::History(_) => "History",
        Response::Ok => "Ok",
        Response::Partial(_) => "Partial",
        Response::Error(_) => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_denied_is_reported_separately_from_not_running() {
        match classify_open_error(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED)) {
            CliError::AccessDenied(message) => {
                assert!(message.contains("access was denied"), "{message}");
            }
            other => panic!("expected AccessDenied, got {other:?}"),
        }
        match classify_open_error(io::Error::from_raw_os_error(2)) {
            CliError::Offline(_) => {}
            other => panic!("expected Offline, got {other:?}"),
        }
    }

    #[test]
    fn daemon_start_command_uses_a_sibling_path_not_a_fixed_drive() {
        let command = daemon_start_command();
        assert!(command.contains("garud-daemon.exe"), "{command}");
        assert!(command.contains("--console"), "{command}");
        if let Some(path) = daemon_exe_path() {
            assert!(path.is_absolute(), "{}", path.display());
            assert_eq!(
                path.parent(),
                std::env::current_exe()
                    .ok()
                    .and_then(|exe| exe.parent().map(|p| p.to_path_buf()))
                    .as_deref()
            );
        }
    }
}
