//! On-demand per-PID forensic queries: loaded DLLs/modules, token privileges,
//! and bounded open kernel handles.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use core_ipc::{LoadedModuleInfo, ProcessHandleInfo, TokenPrivilegeInfo};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupPrivilegeNameW, TokenPrivileges, LUID_AND_ATTRIBUTES,
    SE_PRIVILEGE_ENABLED, SE_PRIVILEGE_ENABLED_BY_DEFAULT, TOKEN_QUERY,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, MODULEENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

const MAX_MODULES: usize = 512;
const MAX_HANDLES_PER_PID: usize = 512;

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: handle is owned by this guard and closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn utf16_slice_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Lists loaded DLLs / modules for one live PID (capped at `MAX_MODULES`).
pub fn list_process_modules(pid: u32) -> Result<Vec<LoadedModuleInfo>, String> {
    if pid == 0 {
        return Err("PID 0 has no user-mode modules".to_string());
    }
    // SAFETY: Toolhelp snapshot for target PID; handle is wrapped in `HandleGuard`.
    let snap =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return Err(format!("cannot snapshot modules for PID {pid} (access denied or exited)"));
    }
    let _guard = HandleGuard(snap);

    let mut entry = MODULEENTRY32W {
        dwSize: size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let mut out = Vec::new();
    // SAFETY: `snap` is live and `entry.dwSize` is initialized.
    let mut ok = unsafe { Module32FirstW(snap, &mut entry) };
    while ok != 0 && out.len() < MAX_MODULES {
        out.push(LoadedModuleInfo {
            name: utf16_slice_to_string(&entry.szModule),
            path: utf16_slice_to_string(&entry.szExePath),
            base_addr: entry.modBaseAddr as usize as u64,
            size_bytes: entry.modBaseSize,
        });
        // SAFETY: `snap` stays valid during iteration.
        ok = unsafe { Module32NextW(snap, &mut entry) };
    }
    Ok(out)
}

/// Lists token privileges for one live PID.
pub fn list_process_privileges(pid: u32) -> Result<Vec<TokenPrivilegeInfo>, String> {
    if pid == 0 {
        return Err("PID 0 has no queryable token".to_string());
    }
    // SAFETY: Handle wrapped in `HandleGuard`.
    let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc_handle.is_null() {
        return Err(format!("cannot open PID {pid} to query token privileges"));
    }
    let _proc_guard = HandleGuard(proc_handle);

    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `proc_handle` is live; `token` is a valid out pointer.
    if unsafe { OpenProcessToken(proc_handle, TOKEN_QUERY, &mut token) } == 0 || token.is_null() {
        return Err(format!("cannot open process token for PID {pid}"));
    }
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    // SAFETY: querying required buffer size for `TokenPrivileges`.
    unsafe {
        GetTokenInformation(token, TokenPrivileges, ptr::null_mut(), 0, &mut needed);
    }
    if needed < size_of::<u32>() as u32 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; needed as usize];
    let mut returned: u32 = 0;
    // SAFETY: `buf` is allocated to `needed` bytes.
    if unsafe {
        GetTokenInformation(
            token,
            TokenPrivileges,
            buf.as_mut_ptr().cast::<c_void>(),
            buf.len() as u32,
            &mut returned,
        )
    } == 0
    {
        return Err(format!("GetTokenInformation(TokenPrivileges) failed for PID {pid}"));
    }
    let valid_len = (returned as usize).min(buf.len());
    if valid_len < size_of::<u32>() {
        return Ok(Vec::new());
    }
    // SAFETY: `valid_len >= 4`.
    let count = unsafe { ptr::read_unaligned(buf.as_ptr().cast::<u32>()) } as usize;
    let entries_start = size_of::<u32>();
    let max_entries = (valid_len.saturating_sub(entries_start)) / size_of::<LUID_AND_ATTRIBUTES>();
    let count = count.min(max_entries);

    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let offset = entries_start + idx * size_of::<LUID_AND_ATTRIBUTES>();
        // SAFETY: bounds checked by `max_entries`.
        let entry = unsafe {
            ptr::read_unaligned(buf.as_ptr().add(offset).cast::<LUID_AND_ATTRIBUTES>())
        };
        let mut name_buf = [0u16; 128];
        let mut name_len = name_buf.len() as u32;
        // SAFETY: `name_buf` has 128 UTF-16 units; `entry.Luid` is valid.
        let name = if unsafe {
            LookupPrivilegeNameW(ptr::null(), &entry.Luid, name_buf.as_mut_ptr(), &mut name_len)
        } != 0
        {
            let take = (name_len as usize).min(name_buf.len());
            String::from_utf16_lossy(&name_buf[..take])
        } else {
            format!("LUID({}:{})", entry.Luid.HighPart, entry.Luid.LowPart)
        };
        out.push(TokenPrivilegeInfo {
            name,
            enabled: (entry.Attributes & SE_PRIVILEGE_ENABLED) != 0,
            enabled_by_default: (entry.Attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT) != 0,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Lists up to `MAX_HANDLES_PER_PID` open kernel handles owned by `pid`.
/// Uses `SystemExtendedHandleInformation` without blocking `ObjectNameInformation`
/// queries on synchronous pipes/ALPC objects.
pub fn list_process_handles(pid: u32) -> Result<Vec<ProcessHandleInfo>, String> {
    if pid == 0 {
        return Err("PID 0 handles are not queryable in user mode".to_string());
    }
    let all = crate::winapi::handles::list_handles()?;
    let mut out = Vec::new();
    for item in all {
        if item.pid != pid {
            continue;
        }
        out.push(ProcessHandleInfo {
            handle: item.handle,
            type_index: item.type_index,
            object_type: format!("Type#{}", item.type_index),
            name: String::new(),
        });
        if out.len() >= MAX_HANDLES_PER_PID {
            break;
        }
    }
    Ok(out)
}
