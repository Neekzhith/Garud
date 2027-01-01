//! Battery and power telemetry via `GetSystemPowerStatus`,
//! `CallNtPowerInformation(SystemBatteryState)`, and best-effort battery IOCTLs.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use core_ipc::BatterySample;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Power::{
    CallNtPowerInformation, GetSystemPowerStatus, SystemBatteryState,
    BATTERY_INFORMATION, BATTERY_QUERY_INFORMATION, BATTERY_STATUS, BATTERY_WAIT_STATUS,
    IOCTL_BATTERY_QUERY_INFORMATION, IOCTL_BATTERY_QUERY_STATUS, IOCTL_BATTERY_QUERY_TAG,
    SYSTEM_BATTERY_STATE, SYSTEM_POWER_STATUS, BatteryInformation,
};

const GENERIC_READ_WRITE: u32 = 0x8000_0000 | 0x4000_0000;

/// Computes battery wear percentage (`0.0..=100.0`) from full-charge and design capacities.
pub fn compute_wear_percent(full_mwh: u32, design_mwh: u32) -> Option<f32> {
    if design_mwh == 0 || full_mwh == 0 {
        return None;
    }
    let ratio = f64::from(full_mwh) / f64::from(design_mwh);
    Some(((1.0 - ratio) * 100.0).clamp(0.0, 100.0) as f32)
}

/// Reads combined battery/power telemetry safely. Never panics when absent (desktops/VMs).
pub fn read_battery_sample() -> BatterySample {
    let mut sample = BatterySample::default();

    let mut status = SYSTEM_POWER_STATUS::default();
    // SAFETY: `status` is a valid writable out pointer on the stack.
    if unsafe { GetSystemPowerStatus(&mut status) } != 0 {
        sample.percent = if status.BatteryLifePercent == 255 {
            None
        } else {
            Some(f32::from(status.BatteryLifePercent))
        };
        sample.on_ac_power = match status.ACLineStatus {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        };
        sample.charging = Some(status.BatteryFlag & 0x08 != 0);
    }

    // `CallNtPowerInformation(SystemBatteryState)` supplies mWh capacities and mW rate
    // without needing SetupAPI device enumeration.
    let mut sbs = SYSTEM_BATTERY_STATE::default();
    // SAFETY: `sbs` matches the exact size of `SYSTEM_BATTERY_STATE`.
    let nt = unsafe {
        CallNtPowerInformation(
            SystemBatteryState,
            ptr::null(),
            0,
            (&mut sbs as *mut SYSTEM_BATTERY_STATE).cast::<c_void>(),
            size_of::<SYSTEM_BATTERY_STATE>() as u32,
        )
    };
    if nt == 0 && sbs.BatteryPresent != 0 {
        if sbs.RemainingCapacity > 0 {
            sample.remaining_capacity_mwh = Some(sbs.RemainingCapacity);
        }
        if sbs.MaxCapacity > 0 {
            sample.full_charged_capacity_mwh = Some(sbs.MaxCapacity);
        }
        let rate_abs = (sbs.Rate as i64).abs();
        if rate_abs > 0 {
            sample.power_draw_mw = Some(rate_abs as f32);
        }
        if sample.on_ac_power.is_none() {
            sample.on_ac_power = Some(sbs.AcOnLine != 0);
        }
        if sample.charging.is_none() {
            sample.charging = Some(sbs.Charging != 0);
        }
    }

    // Best-effort battery IOCTLs for design capacity, cycle count, and voltage.
    if let Some(extra) = query_battery_ioctl(r"\\.\Battery0") {
        if extra.design_capacity_mwh.is_some() {
            sample.design_capacity_mwh = extra.design_capacity_mwh;
        }
        if extra.full_charged_capacity_mwh.is_some() {
            sample.full_charged_capacity_mwh = extra.full_charged_capacity_mwh;
        }
        if extra.cycle_count.is_some() {
            sample.cycle_count = extra.cycle_count;
        }
        if extra.voltage_mv.is_some() {
            sample.voltage_mv = extra.voltage_mv;
        }
        if extra.remaining_capacity_mwh.is_some() {
            sample.remaining_capacity_mwh = extra.remaining_capacity_mwh;
        }
        if extra.power_draw_mw.is_some() {
            sample.power_draw_mw = extra.power_draw_mw;
        }
    }

    if let (Some(full), Some(design)) = (
        sample.full_charged_capacity_mwh,
        sample.design_capacity_mwh,
    ) {
        sample.wear_percent = compute_wear_percent(full, design);
    }

    sample
}

struct IoctlExtra {
    power_draw_mw: Option<f32>,
    remaining_capacity_mwh: Option<u32>,
    full_charged_capacity_mwh: Option<u32>,
    design_capacity_mwh: Option<u32>,
    cycle_count: Option<u32>,
    voltage_mv: Option<u32>,
}

fn query_battery_ioctl(device_path: &str) -> Option<IoctlExtra> {
    let wide: Vec<u16> = device_path.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is NUL-terminated UTF-16; handle is closed below on every exit path.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }

    let mut tag: u32 = 0;
    let mut wait: u32 = 0;
    let mut bytes: u32 = 0;
    // SAFETY: input/output stack pointers match the exact IOCTL payload sizes.
    let ok_tag = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_BATTERY_QUERY_TAG,
            (&mut wait as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
            (&mut tag as *mut u32).cast::<c_void>(),
            size_of::<u32>() as u32,
            &mut bytes,
            ptr::null_mut(),
        )
    };
    if ok_tag == 0 || tag == 0 {
        // SAFETY: valid handle returned by CreateFileW.
        unsafe { CloseHandle(handle) };
        return None;
    }

    let mut extra = IoctlExtra {
        power_draw_mw: None,
        remaining_capacity_mwh: None,
        full_charged_capacity_mwh: None,
        design_capacity_mwh: None,
        cycle_count: None,
        voltage_mv: None,
    };

    let bqi = BATTERY_QUERY_INFORMATION {
        BatteryTag: tag,
        InformationLevel: BatteryInformation,
        AtRate: 0,
    };
    let mut info = BATTERY_INFORMATION::default();
    let mut info_bytes: u32 = 0;
    // SAFETY: input and output pointers match `BATTERY_QUERY_INFORMATION` and `BATTERY_INFORMATION`.
    let ok_info = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_BATTERY_QUERY_INFORMATION,
            (&bqi as *const BATTERY_QUERY_INFORMATION).cast::<c_void>(),
            size_of::<BATTERY_QUERY_INFORMATION>() as u32,
            (&mut info as *mut BATTERY_INFORMATION).cast::<c_void>(),
            size_of::<BATTERY_INFORMATION>() as u32,
            &mut info_bytes,
            ptr::null_mut(),
        )
    };
    if ok_info != 0 {
        if info.DesignedCapacity > 0 && info.DesignedCapacity != u32::MAX {
            extra.design_capacity_mwh = Some(info.DesignedCapacity);
        }
        if info.FullChargedCapacity > 0 && info.FullChargedCapacity != u32::MAX {
            extra.full_charged_capacity_mwh = Some(info.FullChargedCapacity);
        }
        if info.CycleCount > 0 {
            extra.cycle_count = Some(info.CycleCount);
        }
    }

    let bws = BATTERY_WAIT_STATUS {
        BatteryTag: tag,
        Timeout: 0,
        PowerState: 0,
        LowCapacity: 0,
        HighCapacity: 0,
    };
    let mut bs = BATTERY_STATUS::default();
    let mut bs_bytes: u32 = 0;
    // SAFETY: input and output pointers match `BATTERY_WAIT_STATUS` and `BATTERY_STATUS`.
    let ok_status = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_BATTERY_QUERY_STATUS,
            (&bws as *const BATTERY_WAIT_STATUS).cast::<c_void>(),
            size_of::<BATTERY_WAIT_STATUS>() as u32,
            (&mut bs as *mut BATTERY_STATUS).cast::<c_void>(),
            size_of::<BATTERY_STATUS>() as u32,
            &mut bs_bytes,
            ptr::null_mut(),
        )
    };
    if ok_status != 0 {
        if bs.Capacity > 0 && bs.Capacity != u32::MAX {
            extra.remaining_capacity_mwh = Some(bs.Capacity);
        }
        if bs.Voltage > 0 && bs.Voltage != u32::MAX {
            extra.voltage_mv = Some(bs.Voltage);
        }
        let rate_abs = (bs.Rate as i64).abs();
        if rate_abs > 0 && rate_abs < i32::MAX as i64 {
            extra.power_draw_mw = Some(rate_abs as f32);
        }
    }

    // SAFETY: valid handle returned by CreateFileW.
    unsafe { CloseHandle(handle) };
    Some(extra)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wear_percent_clamps_and_handles_zero() {
        assert_eq!(compute_wear_percent(0, 50_000), None);
        assert_eq!(compute_wear_percent(40_000, 0), None);
        let w = compute_wear_percent(40_000, 50_000).expect("wear");
        assert!((w - 20.0).abs() < 1e-3);
        let clamped = compute_wear_percent(52_000, 50_000).expect("clamped");
        assert!((clamped - 0.0).abs() < 1e-3);
    }
}
