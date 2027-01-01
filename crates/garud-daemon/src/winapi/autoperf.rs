//! Performance controls for the auto-rules engine and trigger probes.
//!
//! Priority class, core affinity, and EcoQoS (`ProcessPowerThrottling`) are set
//! on one process handle. Every function checks for errors and never panics.

use std::ffi::c_void;
use std::mem::size_of;

use core_ipc::AutoPriority;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::Threading::{
    GetPriorityClass, GetProcessAffinityMask, OpenProcess, SetPriorityClass, SetProcessAffinityMask,
    SetProcessInformation, ABOVE_NORMAL_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS,
    HIGH_PRIORITY_CLASS, IDLE_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, PROCESS_INFORMATION_CLASS,
    PROCESS_POWER_THROTTLING_CURRENT_VERSION, PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
    PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_INFORMATION, PROCESS_SET_INFORMATION,
    ProcessPowerThrottling,
};
use windows_sys::Win32::UI::Shell::{
    SHQueryUserNotificationState, QUNS_BUSY, QUNS_RUNNING_D3D_FULL_SCREEN,
};

fn priority_value(priority: AutoPriority) -> u32 {
    match priority {
        AutoPriority::Idle => IDLE_PRIORITY_CLASS,
        AutoPriority::BelowNormal => BELOW_NORMAL_PRIORITY_CLASS,
        AutoPriority::Normal => NORMAL_PRIORITY_CLASS,
        AutoPriority::AboveNormal => ABOVE_NORMAL_PRIORITY_CLASS,
        AutoPriority::High => HIGH_PRIORITY_CLASS,
    }
}

fn open_for_control(pid: u32) -> Result<windows_sys::Win32::Foundation::HANDLE, String> {
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let handle = unsafe {
        OpenProcess(
            PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION,
            0,
            pid,
        )
    };
    if handle.is_null() {
        Err(format!(
            "cannot open process {pid}: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(handle)
    }
}

/// Sets a static priority class on one process.
pub fn apply_priority(pid: u32, priority: AutoPriority) -> Result<(), String> {
    let handle = open_for_control(pid)?;
    // SAFETY: handle is live with PROCESS_SET_INFORMATION.
    let ok = unsafe { SetPriorityClass(handle, priority_value(priority)) };
    let error = std::io::Error::last_os_error();
    // SAFETY: handle is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        Err(format!("SetPriorityClass({pid}) failed: {error}"))
    } else {
        Ok(())
    }
}

/// Reads the current priority class of one process.
pub fn current_priority(pid: u32) -> Option<u32> {
    let handle = open_for_control(pid).ok()?;
    // SAFETY: handle is live with query rights.
    let class = unsafe { GetPriorityClass(handle) };
    // SAFETY: handle is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if class == 0 { None } else { Some(class) }
}

/// Sets the current priority class value directly, for revert.
pub fn restore_priority(pid: u32, class: u32) -> Result<(), String> {
    let handle = open_for_control(pid)?;
    // SAFETY: handle is live with PROCESS_SET_INFORMATION.
    let ok = unsafe { SetPriorityClass(handle, class) };
    let error = std::io::Error::last_os_error();
    // SAFETY: handle is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        Err(format!("SetPriorityClass({pid}) failed: {error}"))
    } else {
        Ok(())
    }
}

/// Sets a core affinity mask on one process. A zero mask is refused.
pub fn apply_affinity(pid: u32, mask: u64) -> Result<(), String> {
    if mask == 0 {
        return Err("affinity mask must not be zero".to_string());
    }
    let handle = open_for_control(pid)?;
    // SAFETY: handle is live with PROCESS_SET_INFORMATION.
    let ok = unsafe { SetProcessAffinityMask(handle, mask as usize) };
    let error = std::io::Error::last_os_error();
    // SAFETY: handle is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        Err(format!("SetProcessAffinityMask({pid}) failed: {error}"))
    } else {
        Ok(())
    }
}

/// Reads the current process affinity mask.
pub fn current_affinity(pid: u32) -> Option<u64> {
    let handle = open_for_control(pid).ok()?;
    let mut process_mask: usize = 0;
    let mut system_mask: usize = 0;
    // SAFETY: handle is live; both out pointers are valid.
    let ok = unsafe { GetProcessAffinityMask(handle, &mut process_mask, &mut system_mask) };
    // SAFETY: handle is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 { None } else { Some(process_mask as u64) }
}

/// Restores the process affinity mask to a previously read value.
pub fn restore_affinity(pid: u32, mask: u64) -> Result<(), String> {
    apply_affinity(pid, mask)
}

/// Sets or clears Windows EcoQoS (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED`).
pub fn set_ecoqos(pid: u32, enabled: bool) -> Result<(), String> {
    let handle = open_for_control(pid)?;
    let state = PROCESS_POWER_THROTTLING_STATE {
        Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
        StateMask: if enabled {
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED
        } else {
            0
        },
    };
    // SAFETY: handle is live and `state` is a valid struct of the given size.
    let ok = unsafe {
        SetProcessInformation(
            handle,
            ProcessPowerThrottling as PROCESS_INFORMATION_CLASS,
            &state as *const _ as *const c_void,
            size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        )
    };
    let error = std::io::Error::last_os_error();
    // SAFETY: handle is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        Err(format!("SetProcessInformation EcoQoS({pid}) failed: {error}"))
    } else {
        Ok(())
    }
}

/// `Some(true)` when the machine runs on battery, `Some(false)` on AC power.
pub fn on_battery() -> Option<bool> {
    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` is a valid out pointer.
    let ok = unsafe { GetSystemPowerStatus(&mut status) };
    if ok == 0 {
        return None;
    }
    match status.ACLineStatus {
        0 => Some(true),
        1 => Some(false),
        _ => None,
    }
}

/// `true` when a fullscreen game or D3D fullscreen app is in the foreground.
pub fn fullscreen_app_running() -> bool {
    let mut state = 0;
    // SAFETY: `state` is a valid out pointer.
    let result = unsafe { SHQueryUserNotificationState(&mut state) };
    result == 0 && (state == QUNS_BUSY || state == QUNS_RUNNING_D3D_FULL_SCREEN)
}

