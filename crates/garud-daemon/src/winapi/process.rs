//! Process details and process controls through Win32 and ntdll.
//!
//! Working directory and command line use `NtQueryInformationProcess` and one
//! `ReadProcessMemory` read of the x64 PEB layout. Garud is x64 only.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use core_ipc::IntegrityLevel;
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenIntegrityLevel, TokenUser, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_TERMINATE, PROCESS_VM_READ,
};

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: HANDLE,
        info_class: u32,
        info: *mut c_void,
        info_len: u32,
        return_len: *mut u32,
    ) -> i32;
    fn NtSuspendProcess(process: HANDLE) -> i32;
    fn NtResumeProcess(process: HANDLE) -> i32;
}

const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const PROCESS_BASIC_INFORMATION: u32 = 0;

/// One process row from the Toolhelp snapshot.
#[derive(Debug, Clone)]
pub struct RawProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
}

/// Process details gathered from Win32 calls.
#[derive(Debug, Clone)]
pub struct ProcessDetails {
    pub image_path: String,
    pub command_line: String,
    pub working_directory: String,
    pub user: String,
    pub session_id: u32,
    pub integrity: IntegrityLevel,
    pub start_time_ms: i64,
}

fn filetime_to_unix_ms(ft: FILETIME) -> i64 {
    let ticks = ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64;
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if ticks <= EPOCH_DIFF {
        0
    } else {
        ((ticks - EPOCH_DIFF) / 10_000) as i64
    }
}

/// Lists every process with its parent id and executable name.
pub fn raw_processes() -> Vec<RawProcess> {
    // SAFETY: TH32CS_SNAPPROCESS with PID 0 creates a process snapshot.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut processes = Vec::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `snapshot` is live and `entry` is a valid out pointer with dwSize set.
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
    while ok != 0 {
        let end = entry
            .szExeFile
            .iter()
            .position(|ch| *ch == 0)
            .unwrap_or(entry.szExeFile.len());
        processes.push(RawProcess {
            pid: entry.th32ProcessID,
            parent_pid: entry.th32ParentProcessID,
            name: String::from_utf16_lossy(&entry.szExeFile[..end]),
        });
        // SAFETY: `snapshot` stays live for the whole walk.
        ok = unsafe { Process32NextW(snapshot, &mut entry) };
    }

    // SAFETY: `snapshot` came from CreateToolhelp32Snapshot and is closed once.
    unsafe {
        CloseHandle(snapshot);
    }
    processes
}

/// Image path of one live process, when it can be opened.
pub fn image_path(pid: u32) -> Option<String> {
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    // SAFETY: `handle` is live; `buffer` has 1024 UTF-16 units.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) };
    // SAFETY: `handle` came from OpenProcess and is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 || len == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..len as usize]))
}

fn open_with_details(pid: u32) -> HANDLE {
    let full = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let handle = unsafe { OpenProcess(full, 0, pid) };
    if !handle.is_null() {
        return handle;
    }
    // SAFETY: same call with query-limited rights only.
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid) }
}

fn query_unicode(handle: HANDLE, class: u32) -> Option<String> {
    let mut buffer = vec![0u8; 8192];
    let mut returned: u32 = 0;
    // SAFETY: `handle` is live; `buffer` is writable for its full length.
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            class,
            buffer.as_mut_ptr().cast::<c_void>(),
            buffer.len() as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return None;
    }
    // UNICODE_STRING layout on x64: Length u16, MaximumLength u16, pad u32, Buffer pointer.
    let length = u16::from_le_bytes([buffer[0], buffer[1]]) as usize;
    let ptr_bytes: [u8; 8] = buffer[8..16].try_into().ok()?;
    let string_ptr = usize::from_le_bytes(ptr_bytes);
    if length == 0 || string_ptr == 0 {
        return Some(String::new());
    }
    // The string lives inside `buffer`; read it through the pointer only if it is in range.
    let base = buffer.as_ptr() as usize;
    let offset = string_ptr.checked_sub(base)?;
    if offset + length > buffer.len() {
        return None;
    }
    // SAFETY: range was checked against the live buffer.
    let units: Vec<u16> = buffer[offset..offset + length]
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn read_remote(handle: HANDLE, address: usize, buffer: &mut [u8]) -> bool {
    let mut transferred: usize = 0;
    // SAFETY: `handle` is live with VM_READ; `buffer` is writable for its length.
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            address as *const c_void,
            buffer.as_mut_ptr().cast::<c_void>(),
            buffer.len(),
            &mut transferred,
        )
    };
    ok != 0 && transferred == buffer.len()
}

fn working_directory(handle: HANDLE) -> Option<String> {
    let mut info = [0u8; 48];
    let mut returned: u32 = 0;
    // SAFETY: `handle` is live; `info` is writable for its length.
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_BASIC_INFORMATION,
            info.as_mut_ptr().cast::<c_void>(),
            info.len() as u32,
            &mut returned,
        )
    };
    if status < 0 {
        return None;
    }
    let peb = usize::from_le_bytes(info[8..16].try_into().ok()?);
    if peb == 0 {
        return None;
    }

    // x64 layout: PEB.ProcessParameters at +0x20.
    let mut params_bytes = [0u8; 8];
    if !read_remote(handle, peb + 0x20, &mut params_bytes) {
        return None;
    }
    let process_params = usize::from_le_bytes(params_bytes);
    if process_params == 0 {
        return None;
    }

    // RTL_USER_PROCESS_PARAMETERS.CurrentDirectory at +0x38 (UNICODE_STRING, 16 bytes).
    let mut current = [0u8; 16];
    if !read_remote(handle, process_params + 0x38, &mut current) {
        return None;
    }
    let length = u16::from_le_bytes([current[0], current[1]]) as usize;
    let buffer_ptr = usize::from_le_bytes(current[8..16].try_into().ok()?);
    if length == 0 || buffer_ptr == 0 || length > 4096 {
        return None;
    }
    let mut text = vec![0u8; length];
    if !read_remote(handle, buffer_ptr, &mut text) {
        return None;
    }
    let units: Vec<u16> = text
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn token_strings(handle: HANDLE) -> (String, IntegrityLevel) {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `handle` is live; `token` is a valid out pointer.
    let ok = unsafe { OpenProcessToken(handle, TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return (String::new(), IntegrityLevel::Medium);
    }

    let mut user = String::new();
    let mut needed: u32 = 0;
    // SAFETY: a null buffer with zero length asks for the required size.
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed > 0 {
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: `buffer` has `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok != 0 {
            // SAFETY: the buffer holds a TOKEN_USER; the SID pointer is owned by the buffer.
            let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
            if !sid.is_null() {
                let mut name = vec![0u16; 256];
                let mut name_len = name.len() as u32;
                let mut domain = vec![0u16; 256];
                let mut domain_len = domain.len() as u32;
                let mut sid_type: i32 = 0;
                // SAFETY: `sid` is valid; the buffers are writable with lengths passed in.
                let ok = unsafe {
                    LookupAccountSidW(
                        ptr::null(),
                        sid,
                        name.as_mut_ptr(),
                        &mut name_len,
                        domain.as_mut_ptr(),
                        &mut domain_len,
                        &mut sid_type,
                    )
                };
                if ok != 0 {
                    let name_text = String::from_utf16_lossy(&name[..name_len as usize]);
                    let domain_text =
                        String::from_utf16_lossy(&domain[..domain_len as usize]);
                    if domain_text.is_empty() {
                        user = name_text;
                    } else {
                        user = format!("{domain_text}\\{name_text}");
                    }
                }
            }
        }
    }

    let mut integrity = IntegrityLevel::Medium;
    let mut needed: u32 = 0;
    // SAFETY: a null buffer with zero length asks for the required size.
    unsafe {
        GetTokenInformation(token, TokenIntegrityLevel, ptr::null_mut(), 0, &mut needed);
    }
    if needed > 0 {
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: `buffer` has `needed` bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenIntegrityLevel,
                buffer.as_mut_ptr().cast::<c_void>(),
                needed,
                &mut needed,
            )
        };
        if ok != 0 {
            let valid_len = (needed as usize).min(buffer.len());
            if valid_len >= std::mem::size_of::<TOKEN_MANDATORY_LABEL>() {
                // SAFETY: `buffer` has at least `size_of::<TOKEN_MANDATORY_LABEL>()`
                // initialized bytes written by GetTokenInformation.
                let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid };
                if !sid.is_null() {
                    let buf_start = buffer.as_ptr() as usize;
                    let sid_addr = sid as usize;
                    if let Some(offset) = sid_addr.checked_sub(buf_start) {
                        if offset < valid_len {
                            if let Some(level) =
                                integrity_from_sid_bytes(&buffer[offset..valid_len])
                            {
                                integrity = level;
                            }
                        }
                    }
                }
            }
        }
    }

    // SAFETY: `token` came from OpenProcessToken and is closed once.
    unsafe {
        CloseHandle(token);
    }
    (user, integrity)
}

/// Details for one live process. Returns `None` when the process cannot be opened.
pub fn details(pid: u32) -> Option<ProcessDetails> {
    let handle = open_with_details(pid);
    if handle.is_null() {
        return None;
    }

    let mut buffer = [0u16; 1024];
    let mut len = buffer.len() as u32;
    // SAFETY: `handle` is live; `buffer` has 1024 UTF-16 units.
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut len) };
    let image_path = if ok != 0 && len > 0 {
        String::from_utf16_lossy(&buffer[..len as usize])
    } else {
        String::new()
    };

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is live; the FILETIME out pointers are valid stack values.
    let times_ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
    let start_time_ms = if times_ok != 0 {
        filetime_to_unix_ms(creation)
    } else {
        0
    };

    let command_line = query_unicode(handle, PROCESS_COMMAND_LINE_INFORMATION).unwrap_or_default();
    let working_directory = working_directory(handle).unwrap_or_default();
    let (user_name, integrity) = token_strings(handle);

    let mut session_id: u32 = 0;
    // SAFETY: `session_id` is a valid out pointer.
    let session_ok = unsafe { ProcessIdToSessionId(pid, &mut session_id) };
    if session_ok == 0 {
        session_id = 0;
    }

    // SAFETY: `handle` came from OpenProcess and is closed once.
    unsafe {
        CloseHandle(handle);
    }

    Some(ProcessDetails {
        image_path,
        command_line,
        working_directory,
        user: user_name,
        session_id,
        integrity,
        start_time_ms,
    })
}

/// Ends one process with `TerminateProcess`.
pub fn terminate(pid: u32) -> Result<(), String> {
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "cannot open process {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `handle` is live with PROCESS_TERMINATE.
    let ok = unsafe { TerminateProcess(handle, 1) };
    let error = std::io::Error::last_os_error();
    // SAFETY: `handle` came from OpenProcess and is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return Err(format!("TerminateProcess({pid}) failed: {error}"));
    }
    Ok(())
}

fn nt_control(pid: u32, suspend: bool) -> Result<(), String> {
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "cannot open process {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `handle` is live with PROCESS_SUSPEND_RESUME.
    let status = unsafe {
        if suspend {
            NtSuspendProcess(handle)
        } else {
            NtResumeProcess(handle)
        }
    };
    // SAFETY: `handle` came from OpenProcess and is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if status < 0 {
        return Err(format!(
            "{} process {pid} failed: status 0x{:08X}",
            if suspend { "suspend" } else { "resume" },
            status as u32
        ));
    }
    Ok(())
}

/// Suspends every thread of one process.
pub fn suspend(pid: u32) -> Result<(), String> {
    nt_control(pid, true)
}

/// Resumes one suspended process.
pub fn resume(pid: u32) -> Result<(), String> {
    nt_control(pid, false)
}

/// Builds the debugger command that IFEO runs instead of a disabled app.
pub fn ifeo_block_command() -> String {
    match std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        Some(root) => format!(
            r"{}\System32\cmd.exe /c exit",
            std::path::PathBuf::from(root).display()
        ),
        None => "cmd.exe /c exit".to_string(),
    }
}

/// Returns `true` only if an existing IFEO `Debugger` value matches Garud's own
/// launch-block command (`...\System32\cmd.exe /c exit` or `cmd.exe /c exit`),
/// so pre-existing third-party debuggers are never removed on uninstall.
pub fn is_garud_ifeo_command(value: &str) -> bool {
    let norm = value.trim().to_ascii_lowercase().replace('/', "\\");
    let collapsed = norm.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed == "cmd.exe \\c exit" || collapsed.ends_with("\\system32\\cmd.exe \\c exit")
}

/// Executable file name from a full path or bare name.
pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path).trim()
}

/// Maps a Windows Mandatory Integrity RID (`S-1-16-<RID>`) to [`IntegrityLevel`].
fn integrity_from_rid(rid: u32) -> IntegrityLevel {
    match rid {
        0x4000.. => IntegrityLevel::System,
        0x3000..0x4000 => IntegrityLevel::High,
        0x2000..0x3000 => IntegrityLevel::Medium,
        0x1000..0x2000 => IntegrityLevel::Low,
        _ => IntegrityLevel::Untrusted,
    }
}

/// Parses the final sub-authority RID from a raw Windows SID buffer.
///
/// A SID header is 8 bytes (`Revision: u8`, `SubAuthorityCount: u8`,
/// `IdentifierAuthority: [u8; 6]`), so `SubAuthority[0]` starts at byte offset 8
/// (`u32` offset 2). Returns `None` when the buffer is truncated or has zero
/// sub-authorities.
fn integrity_from_sid_bytes(sid_bytes: &[u8]) -> Option<IntegrityLevel> {
    if sid_bytes.len() < 8 {
        return None;
    }
    let count = sid_bytes[1] as usize;
    if count == 0 {
        return None;
    }
    let rid_offset = 8usize.checked_add(count.checked_sub(1)?.checked_mul(4)?)?;
    let raw = sid_bytes.get(rid_offset..rid_offset.checked_add(4)?)?;
    let rid = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    Some(integrity_from_rid(rid))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a synthetic `S-1-16-<rid>` mandatory integrity SID byte buffer.
    fn mandatory_sid(rid: u32) -> Vec<u8> {
        let mut buf = vec![
            1, // Revision
            1, // SubAuthorityCount
            0, 0, 0, 0, 0, 16, // SECURITY_MANDATORY_LABEL_AUTHORITY (5)
        ];
        buf.extend_from_slice(&rid.to_le_bytes());
        buf
    }

    #[test]
    fn integrity_sid_maps_standard_rids_accurately() {
        assert_eq!(
            integrity_from_sid_bytes(&mandatory_sid(0x0000)),
            Some(IntegrityLevel::Untrusted)
        );
        assert_eq!(
            integrity_from_sid_bytes(&mandatory_sid(0x1000)),
            Some(IntegrityLevel::Low)
        );
        assert_eq!(
            integrity_from_sid_bytes(&mandatory_sid(0x2000)),
            Some(IntegrityLevel::Medium)
        );
        // MediumPlus (0x2100) maps to Medium.
        assert_eq!(
            integrity_from_sid_bytes(&mandatory_sid(0x2100)),
            Some(IntegrityLevel::Medium)
        );
        assert_eq!(
            integrity_from_sid_bytes(&mandatory_sid(0x3000)),
            Some(IntegrityLevel::High)
        );
        assert_eq!(
            integrity_from_sid_bytes(&mandatory_sid(0x4000)),
            Some(IntegrityLevel::System)
        );
        // Protected process (0x5000) maps to System.
        assert_eq!(
            integrity_from_sid_bytes(&mandatory_sid(0x5000)),
            Some(IntegrityLevel::System)
        );
    }

    #[test]
    fn integrity_sid_rejects_truncated_and_zero_count_buffers() {
        // Empty / truncated SID header.
        assert_eq!(integrity_from_sid_bytes(&[]), None);
        assert_eq!(integrity_from_sid_bytes(&[1, 1, 0, 0, 0, 0, 0]), None);
        // Header present with SubAuthorityCount == 0.
        assert_eq!(integrity_from_sid_bytes(&[1, 0, 0, 0, 0, 0, 0, 16]), None);
        // Count says 1 sub-authority, but buffer stops before the 4-byte RID.
        assert_eq!(
            integrity_from_sid_bytes(&[1, 1, 0, 0, 0, 0, 0, 16, 0x00, 0x20]),
            None
        );
        // Count says 2 sub-authorities, only 1 present.
        let mut short_two = mandatory_sid(0x2000);
        short_two[1] = 2;
        assert_eq!(integrity_from_sid_bytes(&short_two), None);
    }
}

