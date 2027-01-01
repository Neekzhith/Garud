//! `core-ipc` is the contract between the Garud pieces.
//!
//! It holds the shared telemetry structs, the firewall rule schemas, the
//! immutable protected process allowlist, and the binary framing used on the
//! Named Pipe `\\.\pipe\garud_ipc`.
//!
//! This crate makes no Windows API calls and holds no business logic. It is
//! also free of `unsafe` code.

#![forbid(unsafe_code)]

pub mod autorules;
pub mod framing;
pub mod ipc;
pub mod process;
pub mod protocol;
pub mod rules;
pub mod telemetry;

pub use framing::{FrameError, MAX_FRAME_BYTES, decode_frame, encode_frame, read_frame, write_frame};
pub use ipc::{
    ClientMessage, ErrorCode, HistoryResolution, IpcError, Request, Response, ServerMessage,
    check_version,
};
pub use autorules::{
    AutoPriority, AutoRule, AutoRulesFile, AutoTrigger, TriggerContext, is_compiler_name,
    rule_matches, rule_triggered, select_rule,
};
pub use process::{
    AppIcon, AppIconBatch, AppIconRequest, AppInsight, AuditEntry, FileLockInfo, IntegrityLevel,
    KnowledgeBaseEntry, LoadedModuleInfo, PeVersionInfo, ProcessHandleInfo, ProcessRecord,
    ProcessSample, PROTECTED_PROCESSES, ServiceInfo, SignatureStatus, SocketEndpoint,
    SocketProtocol, SocketRecord, TokenPrivilegeInfo, is_protected_process,
};
pub use protocol::{
    APP_DIR_NAME, DATA_DIR, INSTALLED_MARKER, PIPE_NAME, PROTOCOL_VERSION, SERVICE_NAME,
    data_dir, is_installed_mode, ui_data_dir,
};
pub use rules::{AppRule, FirewallMode, RuleSet, RuleTarget, RuleValidationError};
pub use telemetry::{
    AlertPrefs, BatterySample, CpuSample, DiskSample, EventKind, EventPin, GpuAdapterSample,
    GpuSample, MemorySample, NetworkSample, PeakTask, PeakTasks, TelemetryFrame, TimestampMs,
    MAX_MANUAL_PIN_NOTE_LEN,
};
