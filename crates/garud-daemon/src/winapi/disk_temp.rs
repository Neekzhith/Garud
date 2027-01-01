//! Optional NVMe / SMART drive temperature probe via `IOCTL_STORAGE_QUERY_PROPERTY`.
//!
//! Queries `\\.\PhysicalDrive0`..`PhysicalDrive3` with `StorageDeviceTemperatureProperty`.
//! Returns `None` gracefully on unsupported drivers, virtual disks, or non-elevated
//! runs without failing telemetry sampling.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceTemperatureProperty, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_PROPERTY_QUERY, STORAGE_TEMPERATURE_DATA_DESCRIPTOR,
};

const MAX_DRIVES_TO_PROBE: u32 = 4;

/// Returns the highest plausible drive temperature (°C) reported by physical drives.
pub fn max_disk_temp_c() -> Option<f32> {
    let mut best: Option<f32> = None;
    for index in 0..MAX_DRIVES_TO_PROBE {
        if let Some(temp) = probe_drive_temp_c(index) {
            best = Some(match best {
                Some(prev) => prev.max(temp),
                None => temp,
            });
        }
    }
    best
}

fn probe_drive_temp_c(index: u32) -> Option<f32> {
    let path: Vec<u16> = format!(r"\\.\PhysicalDrive{index}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    // Access mask 0 (metadata-only) succeeds without write access when allowed.
    // SAFETY: `path` is NUL-terminated UTF-16.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            0,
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

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceTemperatureProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out_buf = [0u8; 512];
    let mut returned: u32 = 0;
    // SAFETY: `handle` is live; `query` and `out_buf` are valid sized buffers.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const STORAGE_PROPERTY_QUERY).cast::<c_void>(),
            size_of::<STORAGE_PROPERTY_QUERY>() as u32,
            out_buf.as_mut_ptr().cast::<c_void>(),
            out_buf.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    // SAFETY: `handle` came from CreateFileW and is closed once.
    unsafe {
        CloseHandle(handle);
    }
    if ok == 0 {
        return None;
    }
    parse_temperature_descriptor(&out_buf[..(returned as usize).min(out_buf.len())])
}

/// Parses `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` bytes into the highest valid °C reading.
fn parse_temperature_descriptor(bytes: &[u8]) -> Option<f32> {
    let header_size = size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>();
    if bytes.len() < header_size {
        return None;
    }
    // SAFETY: `bytes.len() >= size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>()`,
    // read unaligned to avoid UB.
    let desc: STORAGE_TEMPERATURE_DATA_DESCRIPTOR = unsafe {
        ptr::read_unaligned(bytes.as_ptr().cast::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>())
    };
    let count = desc.InfoCount as usize;
    if count == 0 {
        return None;
    }
    let info_offset = header_size - size_of::<windows_sys::Win32::System::Ioctl::STORAGE_TEMPERATURE_INFO>();
    let info_size = size_of::<windows_sys::Win32::System::Ioctl::STORAGE_TEMPERATURE_INFO>();
    let mut best: Option<f32> = None;
    for i in 0..count.min(16) {
        let start = info_offset.checked_add(i.checked_mul(info_size)?)?;
        let end = start.checked_add(info_size)?;
        if end > bytes.len() {
            break;
        }
        // Temperature is `i16` at byte offset 2 inside STORAGE_TEMPERATURE_INFO.
        let temp_c = i16::from_le_bytes([bytes[start + 2], bytes[start + 3]]) as f32;
        if (1.0..=150.0).contains(&temp_c) {
            best = Some(match best {
                Some(prev) => prev.max(temp_c),
                None => temp_c,
            });
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_temperature_descriptor_and_rejects_short_buffer() {
        assert_eq!(parse_temperature_descriptor(&[]), None);
        assert_eq!(parse_temperature_descriptor(&[0u8; 8]), None);

        let mut buf = vec![0u8; size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>()];
        // InfoCount = 1 at byte offset 12 (Version:4, Size:4, Critical:2, Warning:2, InfoCount:2)
        buf[12..14].copy_from_slice(&1u16.to_le_bytes());
        let info_off = size_of::<STORAGE_TEMPERATURE_DATA_DESCRIPTOR>()
            - size_of::<windows_sys::Win32::System::Ioctl::STORAGE_TEMPERATURE_INFO>();
        // Temperature = 42 C at info_off + 2
        buf[info_off + 2..info_off + 4].copy_from_slice(&42i16.to_le_bytes());
        assert_eq!(parse_temperature_descriptor(&buf), Some(42.0));

        // Zero / implausible temperatures yield None.
        buf[info_off + 2..info_off + 4].copy_from_slice(&0i16.to_le_bytes());
        assert_eq!(parse_temperature_descriptor(&buf), None);
    }

    #[test]
    fn probe_does_not_panic_on_current_machine() {
        // Result may be Some(temp) or None depending on elevation/driver.
        let _ = max_disk_temp_c();
    }
}
