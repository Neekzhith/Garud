//! Process, socket, and audit records, plus the protected process allowlist.

use serde::{Deserialize, Serialize};

use crate::telemetry::TimestampMs;

/// The names in this list are hardcoded and immutable.
///
/// No code path may kill, suspend, or block a process with one of these names.
/// There is no setting, flag, or UI control that removes an entry. The list is
/// exposed as a constant only: this crate has no function that changes it.
pub const PROTECTED_PROCESSES: [&str; 11] = [
    "csrss.exe",
    "lsass.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "svchost.exe",
    "explorer.exe",
    "dwm.exe",
    "System",
    "Registry",
];

/// Returns `true` when `name` matches a protected process.
///
/// The comparison ignores ASCII case and one leading directory path, so both
/// `lsass.exe` and `C:\Windows\System32\lsass.exe` match.
pub fn is_protected_process(name: &str) -> bool {
    let file_name = name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name)
        .trim();

    PROTECTED_PROCESSES
        .iter()
        .any(|entry| file_name.eq_ignore_ascii_case(entry))
}

/// Authenticode result for a process image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureStatus {
    Verified,
    Unsigned,
    Invalid,
}

/// Windows integrity level of a process token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum IntegrityLevel {
    Untrusted,
    Low,
    #[default]
    Medium,
    High,
    System,
}

/// One captured process.
///
/// `start_time_ms` is part of the identity, so a reused PID stays two records.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRecord {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_path: String,
    pub command_line: String,
    pub working_directory: String,
    pub start_time_ms: TimestampMs,
    pub end_time_ms: Option<TimestampMs>,
    pub exit_code: Option<i64>,
    pub user: String,
    pub session_id: u32,
    pub integrity: IntegrityLevel,
    pub signature: SignatureStatus,
    pub publisher: Option<String>,
}

impl ProcessRecord {
    /// The immutable allowlist check for this record.
    pub fn is_protected(&self) -> bool {
        is_protected_process(&self.image_path)
    }
}

/// Per-process resource use at one sample instant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessSample {
    pub pid: u32,
    pub parent_pid: u32,
    /// Executable file name, for example `notepad.exe`.
    pub name: String,
    /// CPU use in percent of the whole machine, 0.0 to 100.0.
    pub cpu_percent: f32,
    /// Working set in bytes.
    pub ram_bytes: u64,
    pub disk_read_bytes_per_sec: u64,
    pub disk_write_bytes_per_sec: u64,
    /// Download rate in bytes per second per process.
    ///
    /// `None` when the ETW network listener is not active (for example when
    /// the daemon runs without administrator rights).
    pub net_down_bytes_per_sec: Option<u64>,
    /// Upload rate in bytes per second per process. See `net_down_bytes_per_sec`.
    pub net_up_bytes_per_sec: Option<u64>,
    /// Private commit bytes (`PrivateUsage`), when readable.
    #[serde(default)]
    pub private_bytes: Option<u64>,
    /// `true` when every thread of the process is in `Suspended` wait state.
    #[serde(default)]
    pub is_suspended: bool,
    /// GPU engine utilization in percent (0.0 to 100.0), max across adapters.
    #[serde(default)]
    pub gpu_percent: f32,
    /// Weighted estimated share of total system power draw in milliwatts.
    #[serde(default)]
    pub est_power_mw: Option<f32>,
}

/// One Windows service entry mapped to its hosting PID (when running).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    pub display_name: String,
    pub pid: Option<u32>,
    pub state: String,
}

/// One loaded DLL / module reported for a live PID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedModuleInfo {
    pub name: String,
    pub path: String,
    pub base_addr: u64,
    pub size_bytes: u32,
}

/// One privilege entry in a process token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenPrivilegeInfo {
    pub name: String,
    pub enabled: bool,
    pub enabled_by_default: bool,
}

/// One open kernel handle owned by a live PID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessHandleInfo {
    pub handle: u64,
    pub type_index: u16,
    pub object_type: String,
    pub name: String,
}

/// Cached RGBA executable icon extracted safely by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIcon {
    pub path: String,
    pub width: u16,
    pub height: u16,
    pub rgba: Vec<u8>,
}

/// One icon request target: a live process id and its image path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIconRequest {
    pub pid: u32,
    pub path: String,
}

/// Outcome of one icon fetch: resolved icons plus requested paths with no icon.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppIconBatch {
    pub icons: Vec<AppIcon>,
    /// Requested paths whose extraction finished without an icon.
    pub unavailable: Vec<String>,
}

/// Transport of a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocketProtocol {
    Tcp,
    Udp,
}

/// One end of a socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SocketEndpoint {
    pub address: String,
    pub port: u16,
}

/// One live TCP or UDP socket, owned by a process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SocketRecord {
    pub pid: u32,
    pub protocol: SocketProtocol,
    pub local: SocketEndpoint,
    pub remote: SocketEndpoint,
    /// For example `ESTABLISHED` or `LISTEN`.
    pub state: String,
    /// The attributed domain, when a DNS lookup matched this connection.
    pub domain: Option<String>,
}

/// One process that holds an open handle to a queried path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileLockInfo {
    pub pid: u32,
    pub name: String,
    /// Handle value inside the holding process.
    pub handle_value: u64,
    /// Handle object type, for example `File` or `Directory`.
    pub kind: String,
    /// Resolved object path of the handle.
    pub path: String,
}

/// Version fields read from a PE `VS_VERSION_INFO` resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PeVersionInfo {
    pub product_name: String,
    pub company_name: String,
    pub file_description: String,
    pub file_version: String,
    pub product_version: String,
    pub legal_copyright: String,
    pub original_filename: String,
}

/// One read-only knowledge-base entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeBaseEntry {
    pub binary_name: String,
    pub description: String,
    pub category: String,
}

/// Offline app insight result: file data from the PE resource, filesystem
/// timestamps, history first-seen, optional on-demand SHA-256, and reference
/// data from the embedded knowledge base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInsight {
    pub path: String,
    /// File data read from the PE `VS_VERSION_INFO` resource.
    pub file_version: Option<PeVersionInfo>,
    /// Reference data from the read-only knowledge base.
    pub knowledge: Option<KnowledgeBaseEntry>,
    /// Filesystem creation timestamp (Unix ms), when readable.
    pub created_ms: Option<i64>,
    /// Filesystem modification timestamp (Unix ms), when readable.
    pub modified_ms: Option<i64>,
    /// Earliest start timestamp recorded in `process_history` for this path.
    pub first_seen_ms: Option<i64>,
    /// Lowercase hex SHA-256 digest computed on demand with caching.
    pub sha256: Option<String>,
}

/// One entry of the audit log.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp_ms: TimestampMs,
    /// The client that asked for the action.
    pub actor: String,
    pub action: String,
    pub target_pid: Option<u32>,
    /// `true` when the action ran, `false` when Garud refused it.
    pub accepted: bool,
    pub detail: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_matches_plain_names_and_full_paths() {
        assert!(is_protected_process("lsass.exe"));
        assert!(is_protected_process("LSASS.EXE"));
        assert!(is_protected_process(r"C:\Windows\System32\csrss.exe"));
        assert!(is_protected_process("System"));
        assert!(is_protected_process("Registry"));
    }

    #[test]
    fn allowlist_rejects_other_names() {
        assert!(!is_protected_process("notepad.exe"));
        assert!(!is_protected_process(""));
        assert!(!is_protected_process("lsass.exe.bak"));
    }
}
