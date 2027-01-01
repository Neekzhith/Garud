//! The request and response messages that travel on the Named Pipe.

use serde::{Deserialize, Serialize};

use crate::autorules::AutoRule;
use crate::process::{
    AppIconBatch, AppIconRequest, AppInsight, AuditEntry, FileLockInfo, LoadedModuleInfo,
    ProcessHandleInfo, ProcessRecord, ProcessSample, ServiceInfo, SocketRecord,
    TokenPrivilegeInfo,
};
use crate::protocol::PROTOCOL_VERSION;
use crate::rules::{AppRule, RuleSet};
use crate::telemetry::{AlertPrefs, EventPin, TelemetryFrame, TimestampMs};

/// Resolution of a history query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HistoryResolution {
    /// One second per row.
    Second,
    /// Ten seconds per row.
    TenSeconds,
    /// One minute per row.
    Minute,
}

/// A command from the UI or the CLI to the daemon.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Request {
    /// Version handshake.
    Ping,
    /// One sample of every lane, now.
    GetSnapshot,
    /// The process table.
    ListProcesses,
    /// Processes active during `[from_ms, to_ms]` from SQLite `process_history`,
    /// bounded safely inside the 8 MiB pipe limit.
    ListProcessHistory {
        from_ms: TimestampMs,
        to_ms: TimestampMs,
    },
    /// Per-process resource use, sampled once per second.
    ListProcessSamples,
    /// The live socket table.
    ListSockets,
    /// The firewall rule set.
    ListRules,
    /// The audit log.
    ListAudit,
    /// Timeline event pins in a time range.
    ListEvents {
        from_ms: TimestampMs,
        to_ms: TimestampMs,
    },
    /// Saves a manual timestamped note pin in SQLite `events`.
    CreateManualPin {
        timestamp_ms: TimestampMs,
        note: String,
    },
    /// Deletes matching manual note pin(s) at `timestamp_ms`.
    DeleteManualPin {
        timestamp_ms: TimestampMs,
        note: String,
    },
    /// Current auto-rules and the last load error, if any.
    GetAutoRules,
    /// Re-reads `rules.toml` and keeps the last good rules on error.
    ReloadAutoRules,
    /// Adds or replaces one auto-rule (priority, affinity, EcoQoS) and persists `rules.toml`.
    SetAutoRule(Box<AutoRule>),
    /// Removes one auto-rule by id and persists `rules.toml`.
    DeleteAutoRule { id: String },
    /// Reads daemon-side alert preferences persisted in `data\alerts.json`.
    GetAlertPrefs,
    /// Updates and persists daemon-side alert preferences in `data\alerts.json`.
    SetAlertPrefs(AlertPrefs),
    /// Lists processes that hold open handles to a file or folder.
    FindFileLocks { path: String },
    /// Closes the listed handles, or kills the holding processes.
    UnlockFile {
        path: String,
        confirm: bool,
        kill: bool,
    },
    /// Offline PE version info plus knowledge-base reference data.
    GetAppInsights { path: String },
    /// Kill one process.
    KillProcess { pid: u32 },
    /// Kill a process and its descendants.
    KillTree { pid: u32 },
    SuspendProcess { pid: u32 },
    ResumeProcess { pid: u32 },
    /// Disable one app by executable file name (IFEO redirection plus termination).
    DisableApp { image_name: String },
    /// Re-enable a previously disabled app (safely reverts Garud's IFEO Debugger entry).
    EnableApp { image_name: String },
    /// Disable every app signed by this publisher.
    DisablePublisher { publisher: String },
    /// Re-enable a previously disabled publisher.
    EnablePublisher { publisher: String },
    /// Add a rule, or replace the rule with the same id.
    SetAppRule(Box<AppRule>),
    DeleteAppRule { id: String },
    /// Turn enforcement off or on. Monitoring continues either way.
    SetEnforcement { enabled: bool },
    /// Pause or resume daemon sampling and activity detection (IPC stays responsive).
    SetMonitoringPaused { paused: bool },
    /// Maps Windows services to hosting PIDs via SCM.
    ListServices,
    /// On-demand list of loaded DLLs/modules for one PID.
    ListProcessModules { pid: u32 },
    /// On-demand list of token privileges for one PID.
    ListProcessPrivileges { pid: u32 },
    /// On-demand bounded list of open kernel handles for one PID.
    ListProcessHandles { pid: u32 },
    /// History rows folded to one resolution.
    GetHistory {
        from_ms: TimestampMs,
        to_ms: TimestampMs,
        resolution: HistoryResolution,
    },
    /// Updates aggregate sampling cadence while an interactive UI window is active.
    SetSamplingInterval {
        fast_ms: u32,
        ui_active: bool,
    },
    /// Fetches cached 24x24 RGBA executable icons for the requested process
    /// targets, queueing uncached ones on the daemon worker.
    GetAppIcons {
        items: Vec<AppIconRequest>,
    },
    Shutdown,
}

/// A stable machine-readable reason for a refusal or a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    BadRequest,
    UnsupportedVersion,
    /// The target is on the immutable protected process allowlist.
    ProtectedProcess,
    NotFound,
    /// Garud refused the action because enforcement is off or bypass is on.
    Refused,
    /// The request is valid, but this build does not serve it yet.
    NotImplemented,
    TooLarge,
    Internal,
}

/// A failure that the daemon sends back instead of a result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcError {
    pub code: ErrorCode,
    pub message: String,
}

impl IpcError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for IpcError {}

/// The answer to one `Request`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Response {
    Pong { protocol_version: u32 },
    Snapshot(Box<TelemetryFrame>),
    Processes(Vec<ProcessRecord>),
    ProcessSamples(Vec<ProcessSample>),
    Sockets(Vec<SocketRecord>),
    Rules(Box<RuleSet>),
    Audit(Vec<AuditEntry>),
    Events(Vec<EventPin>),
    AutoRules {
        rules: Vec<AutoRule>,
        error: Option<String>,
    },
    AlertPrefs(AlertPrefs),
    FileLocks(Vec<FileLockInfo>),
    AppInsights(Box<AppInsight>),
    AppIcons(AppIconBatch),
    Services(Vec<ServiceInfo>),
    ProcessModules(Vec<LoadedModuleInfo>),
    ProcessPrivileges(Vec<TokenPrivilegeInfo>),
    ProcessHandles(Vec<ProcessHandleInfo>),
    History(Vec<TelemetryFrame>),
    /// The request ran.
    Ok,
    /// Some targets ran and some were refused. Each string names a refused target.
    Partial(Vec<String>),
    Error(IpcError),
}

/// What a client writes to the pipe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientMessage {
    pub protocol_version: u32,
    pub request: Request,
}

impl ClientMessage {
    pub fn new(request: Request) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            request,
        }
    }
}

/// What the daemon writes back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerMessage {
    pub protocol_version: u32,
    pub response: Response,
}

impl ServerMessage {
    pub fn new(response: Response) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            response,
        }
    }

    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(Response::Error(IpcError::new(code, message)))
    }
}

/// The version guard that both sides run before they act on a message.
pub fn check_version(version: u32) -> Result<(), IpcError> {
    if version == PROTOCOL_VERSION {
        Ok(())
    } else {
        Err(IpcError::new(
            ErrorCode::UnsupportedVersion,
            format!(
                "protocol version {version} is not supported, this build speaks {PROTOCOL_VERSION}"
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_mismatch_is_an_error() {
        assert!(check_version(PROTOCOL_VERSION).is_ok());
        let err = check_version(PROTOCOL_VERSION + 1).expect_err("must reject");
        assert_eq!(err.code, ErrorCode::UnsupportedVersion);
    }
}
