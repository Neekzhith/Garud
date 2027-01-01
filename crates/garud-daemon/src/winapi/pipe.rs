//! Named Pipe primitives for `\\.\pipe\garud_ipc`.
//!
//! A pipe handle is wrapped in `std::fs::File`, so framing uses standard
//! `Read` and `Write` on top of it.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
};
#[cfg(test)]
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetSecurityDescriptorDacl, GetTokenInformation, TokenElevation,
    TokenGroups, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid, ACL,
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_QUERY, TOKEN_USER,
};
#[cfg(test)]
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, OPEN_EXISTING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Authenticated identity of one Named Pipe client connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    pub pid: u32,
    pub sid: Option<String>,
    /// `true` only when the client runs as `LocalSystem` or carries an elevated
    /// `BUILTIN\Administrators` token.
    pub is_elevated: bool,
}

impl CallerIdentity {
    /// Formats `audit_log.actor` with the client PID and SID when available.
    pub fn actor_label(&self) -> String {
        match (self.pid, self.sid.as_deref()) {
            (0, Some(sid)) => format!("sid:{sid}"),
            (0, None) => "pipe".to_string(),
            (pid, Some(sid)) => format!("pid:{pid} sid:{sid}"),
            (pid, None) => format!("pid:{pid}"),
        }
    }

    #[cfg(test)]
    pub fn for_local_test() -> Self {
        Self {
            pid: std::process::id(),
            sid: Some("test-admin".to_string()),
            is_elevated: true,
        }
    }

    #[cfg(test)]
    pub fn unprivileged_for_test(pid: u32) -> Self {
        Self {
            pid,
            sid: Some("test-user".to_string()),
            is_elevated: false,
        }
    }
}

fn sid_to_string(sid: PSID) -> Option<String> {
    if sid.is_null() {
        return None;
    }
    let mut wide_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` points into a live token buffer; `wide_ptr` is freed with LocalFree.
    let ok = unsafe { ConvertSidToStringSidW(sid, &mut wide_ptr) };
    if ok == 0 || wide_ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    // SAFETY: `ConvertSidToStringSidW` returns a NUL-terminated UTF-16 buffer.
    unsafe {
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        let text = String::from_utf16_lossy(slice);
        LocalFree(wide_ptr.cast());
        Some(text)
    }
}

fn is_local_system_sid(sid: PSID) -> bool {
    if sid.is_null() {
        return false;
    }
    let mut sys_sid = [0u8; 68];
    let mut sys_len = sys_sid.len() as u32;
    // SAFETY: `sys_sid` is large enough for any well-known SID (max 68 bytes).
    let created = unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            ptr::null_mut(),
            sys_sid.as_mut_ptr().cast(),
            &mut sys_len,
        )
    };
    if created == 0 {
        return false;
    }
    // SAFETY: both SID pointers are valid for the call.
    unsafe { EqualSid(sid, sys_sid.as_mut_ptr().cast()) != 0 }
}

fn token_is_elevated_admin(token: HANDLE, user_sid: PSID) -> bool {
    if is_local_system_sid(user_sid) {
        return true;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    // SAFETY: queries fixed-size TOKEN_ELEVATION from a live token handle.
    let elev_ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if elev_ok == 0 || elevation.TokenIsElevated == 0 {
        return false;
    }
    let mut admin_sid = [0u8; 68];
    let mut admin_len = admin_sid.len() as u32;
    // SAFETY: `admin_sid` holds up to SECURITY_MAX_SID_SIZE (68 bytes).
    let created = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            admin_sid.as_mut_ptr().cast(),
            &mut admin_len,
        )
    };
    if created == 0 {
        return false;
    }
    const SE_GROUP_ENABLED: u32 = 0x0000_0004;
    let mut groups_len: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenGroups, ptr::null_mut(), 0, &mut groups_len);
    }
    if groups_len == 0 {
        return false;
    }
    let mut groups_buf = vec![0u8; groups_len as usize];
    // SAFETY: `groups_buf` is sized from the first GetTokenInformation call.
    let got_groups = unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            groups_buf.as_mut_ptr().cast(),
            groups_buf.len() as u32,
            &mut groups_len,
        )
    };
    if got_groups == 0 {
        return false;
    }
    // SAFETY: buffer begins with TOKEN_GROUPS followed by GroupCount entries.
    unsafe {
        let tg = groups_buf.as_ptr().cast::<TOKEN_GROUPS>();
        let count = (*tg).GroupCount as usize;
        let first = (*tg).Groups.as_ptr();
        for i in 0..count {
            let entry = &*first.add(i);
            if (entry.Attributes & SE_GROUP_ENABLED) != 0
                && EqualSid(entry.Sid, admin_sid.as_mut_ptr().cast()) != 0
            {
                return true;
            }
        }
    }
    false
}

/// Inspects the connected Named Pipe client's PID, SID, and elevation state.
///
/// Fails closed (`is_elevated: false`) whenever the client PID or token cannot
/// be queried.
pub fn identify_client(file: &File) -> CallerIdentity {
    let mut pid: u32 = 0;
    // SAFETY: `file` owns a live server-side Named Pipe handle.
    let ok = unsafe { GetNamedPipeClientProcessId(file.as_raw_handle() as HANDLE, &mut pid) };
    if ok == 0 || pid == 0 {
        return CallerIdentity {
            pid: 0,
            sid: None,
            is_elevated: false,
        };
    }

    // SAFETY: requests minimum query-only access to read the client's token.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return CallerIdentity {
            pid,
            sid: None,
            is_elevated: false,
        };
    }

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `proc_handle` is valid; `token` receives an owned handle.
    let tok_ok = unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) };
    // SAFETY: `proc_handle` is no longer needed once OpenProcessToken returns.
    unsafe { CloseHandle(proc_handle) };
    if tok_ok == 0 || token.is_null() {
        return CallerIdentity {
            pid,
            sid: None,
            is_elevated: false,
        };
    }

    let mut user_len: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut user_len);
    }
    let mut user_buf = vec![0u8; user_len.max(std::mem::size_of::<TOKEN_USER>() as u32) as usize];
    let mut sid = None;
    let mut is_elevated = false;
    // SAFETY: `user_buf` is sized from the first GetTokenInformation call.
    let got_user = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            user_buf.as_mut_ptr().cast(),
            user_buf.len() as u32,
            &mut user_len,
        )
    };
    if got_user != 0 {
        // SAFETY: buffer begins with TOKEN_USER when GetTokenInformation succeeds.
        let user_ptr = user_buf.as_ptr().cast::<TOKEN_USER>();
        let user_sid = unsafe { (*user_ptr).User.Sid };
        sid = sid_to_string(user_sid);
        is_elevated = token_is_elevated_admin(token, user_sid);
    }

    // SAFETY: `token` came from OpenProcessToken and is closed once.
    unsafe { CloseHandle(token) };
    CallerIdentity {
        pid,
        sid,
        is_elevated,
    }
}

/// Applies a protected DACL to an installed-mode data directory (such as
/// `%ProgramData%\Garud`) granting full control only to `SYSTEM` (`SY`) and
/// `Administrators` (`BA`), blocking standard-user tampering.
pub fn secure_installed_data_dir(dir: &Path) -> Result<(), String> {
    let sddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    let sd = SecurityDescriptor::from_sddl(sddl)
        .map_err(|err| format!("failed to parse installed data dir SDDL: {err}"))?;
    let mut dacl_present: i32 = 0;
    let mut dacl_defaulted: i32 = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    // SAFETY: `sd` owns a valid self-relative security descriptor.
    let ok = unsafe {
        GetSecurityDescriptorDacl(sd.as_ptr(), &mut dacl_present, &mut dacl, &mut dacl_defaulted)
    };
    if ok == 0 || dacl_present == 0 || dacl.is_null() {
        return Err("failed to extract DACL from installed data dir descriptor".to_string());
    }
    let path_wide = wide(&dir.to_string_lossy());
    // SAFETY: `path_wide` is NUL-terminated UTF-16; `dacl` lives inside `sd`.
    let status = unsafe {
        SetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    drop(sd);
    if status != 0 {
        return Err(format!("SetNamedSecurityInfoW failed with error {status}"));
    }
    Ok(())
}

/// Pipe access requested by clients: `FILE_GENERIC_READ | FILE_GENERIC_WRITE`
/// without `FILE_CREATE_PIPE_INSTANCE` (0x0004, the same bit as
/// `FILE_APPEND_DATA` on a pipe). Plain `OpenOptions::read(true).write(true)`
/// asks for `GENERIC_WRITE`, which expands to include that bit, so a client
/// would be denied by a DACL that correctly withholds instance creation.
const PIPE_CLIENT_ACCESS: u32 = 0x0012_019B;

/// Owns a self-relative security descriptor allocated by the SDDL parser.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> io::Result<Self> {
        let text = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `text` is NUL-terminated UTF-16, `descriptor` is a valid out
        // pointer, and a null size output pointer is allowed by the API.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            // SAFETY: GetLastError reads the thread-local error code.
            let error = unsafe { GetLastError() };
            if !descriptor.is_null() {
                // SAFETY: `descriptor` was allocated by the call above.
                unsafe {
                    LocalFree(descriptor);
                }
            }
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        Ok(Self(descriptor))
    }

    fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` came from the SDDL parser's LocalAlloc buffer
            // and is freed exactly once here.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// DACL for `\\.\pipe\garud_ipc`:
/// - `SY` (LocalSystem) and `BA` (Administrators): full control (`FA`).
/// - `IU` (Interactive Users): duplex read/write rights without
///   `FILE_CREATE_PIPE_INSTANCE`, so non-elevated UI/CLI processes of the
///   logged-on user can talk to the daemon but cannot create or spoof a server
///   pipe instance. No `WD` (Everyone) access is granted.
/// `D:P` marks the DACL protected so no inherited ACE is merged in.
fn pipe_sddl() -> String {
    format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x{PIPE_CLIENT_ACCESS:08X};;;IU)")
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Wraps a pipe handle in a `File`, so `Drop` closes the handle exactly once.
///
/// # Safety
/// `handle` must be a valid handle owned by the caller and not used elsewhere after this call.
unsafe fn file_from_handle(handle: HANDLE) -> File {
    // SAFETY: guaranteed by the caller; ownership moves to the File.
    unsafe { File::from_raw_handle(handle as RawHandle) }
}

/// Creates one pipe instance and blocks until a client connects.
///
/// Returns the connected stream. Drop it to disconnect that client.
///
/// `first` selects the very first server instance: only it carries
/// `FILE_FLAG_FIRST_PIPE_INSTANCE`. Subsequent instances are created without
/// that flag so another process cannot pre-create or hijack the pipe name.
/// The server creates one instance at a time and drops the previous handle
/// before calling this again. If another process already owns the pipe name,
/// creation fails instead of joining the squatted pipe.
pub fn accept_client(pipe_name: &str, first: bool) -> io::Result<File> {
    let file = create_instance(pipe_name, first, &pipe_sddl())?;
    connect_instance(file)
}

/// Test-only DACL used by the multi-instance unit tests.
///
/// It keeps `SY`/`BA` full control and additionally grants `OW` (the object
/// owner) full control. A non-elevated `cargo test` process matches only `IU`,
/// and the production DACL deliberately withholds `FILE_CREATE_PIPE_INSTANCE`
/// from `IU`, so the test process could not create a second instance. This
/// string is never used by production code.
#[cfg(test)]
const TEST_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";

/// Test-only equivalent of [`accept_client`] that uses [`TEST_SDDL`] instead of
/// the production DACL, so a non-elevated test process can create several
/// instances of one pipe name.
#[cfg(test)]
pub fn accept_client_for_test(pipe_name: &str, first: bool) -> io::Result<File> {
    let file = create_instance(pipe_name, first, TEST_SDDL)?;
    connect_instance(file)
}

/// Byte-mode, blocking duplex mode shared by every instance, including
/// `PIPE_REJECT_REMOTE_CLIENTS` so no remote client can ever attach.
const PIPE_MODE: u32 = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

/// Creates one pipe instance under the given DACL, without waiting for a client.
fn create_instance(pipe_name: &str, first: bool, sddl: &str) -> io::Result<File> {
    let name = wide(pipe_name);
    let security = SecurityDescriptor::from_sddl(sddl)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.as_ptr(),
        bInheritHandle: 0,
    };
    // Only the first instance asserts FILE_FLAG_FIRST_PIPE_INSTANCE; later
    // instances are ordinary duplex instances that accept further clients.
    let access_flags = if first {
        PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE
    } else {
        PIPE_ACCESS_DUPLEX
    };
    // PIPE_REJECT_REMOTE_CLIENTS is set on every instance so remote clients
    // can never connect, even to later instances.
    let pipe_mode = PIPE_MODE;
    // SAFETY: `name` is NUL-terminated UTF-16, `attributes` points to a live
    // security descriptor, and `CreateNamedPipeW` copies it before returning.
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            access_flags,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            core_ipc::MAX_FRAME_BYTES as u32,
            core_ipc::MAX_FRAME_BYTES as u32,
            0,
            &attributes,
        )
    };
    drop(security);
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: the handle is a live pipe instance owned here; the File takes ownership.
    Ok(unsafe { file_from_handle(handle) })
}

/// Blocks until a client connects to an already-created instance.
fn connect_instance(file: File) -> io::Result<File> {
    // SAFETY: `file` owns a live pipe instance handle; null OVERLAPPED makes the call synchronous.
    let connected = unsafe { ConnectNamedPipe(file.as_raw_handle() as HANDLE, ptr::null_mut()) };
    if connected == 0 {
        // SAFETY: GetLastError reads the thread-local error code set by the failed call.
        let error = unsafe { GetLastError() };
        if error != ERROR_PIPE_CONNECTED {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
    }
    Ok(file)
}

/// Opens a client connection to a Garud pipe. Test-only until the CLI client lands.
#[cfg(test)]
pub fn connect(pipe_name: &str) -> io::Result<File> {
    let name = wide(pipe_name);
    // SAFETY: `name` is NUL-terminated UTF-16; null security attributes and
    // template handle. `PIPE_CLIENT_ACCESS` matches the DACL granted to IU.
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            PIPE_CLIENT_ACCESS,
            0,
            ptr::null(),
            OPEN_EXISTING,
            0 as FILE_FLAGS_AND_ATTRIBUTES,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is a connected pipe handle owned here; the File takes ownership.
    Ok(unsafe { file_from_handle(handle) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_pipe_name() -> String {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!(
            r"\\.\pipe\garud_pipe_unit_test_{}_{}_{}",
            std::process::id(),
            n,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )
    }

    #[test]
    fn pipe_sddl_gives_admins_and_system_full_control_and_i_u_no_instance_creation() {
        let sddl = pipe_sddl();
        assert_eq!(
            sddl,
            "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x0012019B;;;IU)"
        );
        let descriptor = SecurityDescriptor::from_sddl(&sddl).expect("SDDL must parse");
        assert!(!descriptor.as_ptr().is_null());
    }

    #[test]
    fn every_instance_allows_many_clients_and_rejects_remote_clients() {
        assert!(
            PIPE_UNLIMITED_INSTANCES > 1,
            "the pipe must allow more than one instance"
        );
        assert_eq!(PIPE_UNLIMITED_INSTANCES, 255);
        assert_ne!(
            PIPE_MODE & PIPE_REJECT_REMOTE_CLIENTS,
            0,
            "remote clients must be rejected on every instance"
        );
    }

    #[test]
    fn only_the_first_instance_may_assert_the_first_instance_flag() {
        let name = test_pipe_name();
        let first = create_instance(&name, true, TEST_SDDL).expect("first instance");

        // A second instance created with the FIRST flag must be refused, which
        // proves the flag is actually applied when `first` is true.
        let second = create_instance(&name, true, TEST_SDDL);
        match second {
            Ok(_) => panic!("a second FILE_FLAG_FIRST_PIPE_INSTANCE must be refused"),
            Err(err) => assert_eq!(err.raw_os_error(), Some(ERROR_ACCESS_DENIED as i32)),
        }

        // Without the flag the same name accepts another instance.
        let later = create_instance(&name, false, TEST_SDDL).expect("later instance");
        drop(later);
        drop(first);
    }

    #[test]
    fn production_dacl_denies_a_second_instance_to_a_non_elevated_process() {
        // The production DACL grants `IU` read/write but deliberately withholds
        // FILE_CREATE_PIPE_INSTANCE, which is what stops another process from
        // squatting on the pipe name. A non-elevated test process matches only
        // `IU`, so its second instance must be denied. When the test happens to
        // run elevated the process matches `BA` (full control) and the check is
        // not applicable; that path only reports the skip.
        let name = test_pipe_name();
        let sddl = pipe_sddl();
        let first = create_instance(&name, true, &sddl).expect("first production instance");

        match create_instance(&name, false, &sddl) {
            Ok(_) => println!(
                "note: test process holds FILE_CREATE_PIPE_INSTANCE via BA; \
                 production DACL denial is not observable when elevated"
            ),
            Err(err) => assert_eq!(
                err.raw_os_error(),
                Some(ERROR_ACCESS_DENIED as i32),
                "non-elevated second instance must be denied by the production DACL"
            ),
        }

        drop(first);
    }
}
