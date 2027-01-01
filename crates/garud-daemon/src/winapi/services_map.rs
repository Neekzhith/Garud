//! Windows Service Control Manager (SCM) service-to-PID mapping.

use std::mem::size_of;
use std::ptr;

use core_ipc::ServiceInfo;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_HANDLE, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_CONTINUE_PENDING,
    SERVICE_PAUSED, SERVICE_PAUSE_PENDING, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATE_ALL, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_DRIVER, SERVICE_WIN32,
};

struct ScmGuard(SC_HANDLE);

impl Drop for ScmGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle came from OpenSCManagerW and is closed once.
            unsafe {
                CloseServiceHandle(self.0);
            }
        }
    }
}

fn wide_ptr_to_string(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: SCM guarantees NUL-terminated UTF-16 strings inside the output buffer.
    unsafe {
        while *p.add(len) != 0 && len < 4096 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

fn state_label(code: u32) -> &'static str {
    match code {
        SERVICE_RUNNING => "Running",
        SERVICE_STOPPED => "Stopped",
        SERVICE_PAUSED => "Paused",
        SERVICE_START_PENDING => "StartPending",
        SERVICE_STOP_PENDING => "StopPending",
        SERVICE_CONTINUE_PENDING => "ContinuePending",
        SERVICE_PAUSE_PENDING => "PausePending",
        _ => "Unknown",
    }
}

/// Enumerates all Win32 services and maps active ones to their hosting PID.
pub fn list_services() -> Result<Vec<ServiceInfo>, String> {
    // SAFETY: null machine/database selects local active SCM database.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if scm.is_null() {
        return Err("OpenSCManagerW failed to open local service database".to_string());
    }
    let _guard = ScmGuard(scm);

    let mut bytes_needed: u32 = 0;
    let mut services_returned: u32 = 0;
    let mut resume_handle: u32 = 0;

    // SAFETY: probing required buffer size with null buffer and zero length.
    unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            ptr::null(),
        );
    }
    if bytes_needed == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; bytes_needed as usize];
    resume_handle = 0;
    // SAFETY: `buf` is allocated to `bytes_needed` bytes reported by SCM.
    let ok = unsafe {
        EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut bytes_needed,
            &mut services_returned,
            &mut resume_handle,
            ptr::null(),
        )
    };
    if ok == 0 {
        return Err("EnumServicesStatusExW failed to enumerate services".to_string());
    }

    let max_entries = buf.len() / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
    let count = (services_returned as usize).min(max_entries);
    let mut out = Vec::with_capacity(count);
    let entries = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
    for idx in 0..count {
        // SAFETY: `idx < count <= max_entries` within `buf`.
        let entry = unsafe { ptr::read_unaligned(entries.add(idx)) };
        let pid = (entry.ServiceStatusProcess.dwProcessId > 0)
            .then_some(entry.ServiceStatusProcess.dwProcessId);
        out.push(ServiceInfo {
            name: wide_ptr_to_string(entry.lpServiceName),
            display_name: wide_ptr_to_string(entry.lpDisplayName),
            pid,
            state: state_label(entry.ServiceStatusProcess.dwCurrentState).to_string(),
        });
    }
    out.sort_by_key(|s| s.name.to_ascii_lowercase());
    Ok(out)
}

/// Enumerates all installed Win32 services and kernel drivers as
/// `(service_name, display_name, is_driver)`.
pub fn list_services_and_drivers() -> Result<Vec<(String, String, bool)>, String> {
    // SAFETY: null machine/database selects local active SCM database.
    let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_ENUMERATE_SERVICE) };
    if scm.is_null() {
        return Err("OpenSCManagerW failed to open local service database".to_string());
    }
    let _guard = ScmGuard(scm);

    let mut out = Vec::new();
    for (svc_type, is_driver) in [(SERVICE_WIN32, false), (SERVICE_DRIVER, true)] {
        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let mut resume_handle: u32 = 0;
        // SAFETY: probing required buffer size with null buffer and zero length.
        unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                svc_type,
                SERVICE_STATE_ALL,
                ptr::null_mut(),
                0,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                ptr::null(),
            );
        }
        if bytes_needed == 0 {
            continue;
        }
        let mut buf = vec![0u8; bytes_needed as usize];
        resume_handle = 0;
        // SAFETY: `buf` is allocated to `bytes_needed` bytes reported by SCM.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                svc_type,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                ptr::null(),
            )
        };
        if ok == 0 {
            continue;
        }
        let max_entries = buf.len() / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
        let count = (services_returned as usize).min(max_entries);
        let entries = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
        for idx in 0..count {
            // SAFETY: `idx < count <= max_entries` within `buf`.
            let entry = unsafe { ptr::read_unaligned(entries.add(idx)) };
            let name = wide_ptr_to_string(entry.lpServiceName);
            if !name.is_empty() {
                let display = wide_ptr_to_string(entry.lpDisplayName);
                out.push((name, display, is_driver));
            }
        }
    }
    Ok(out)
}
