//! Image File Execution Options (IFEO) redirection for DisableApp.

use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegOpenKeyExW,
    RegQueryInfoKeyW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE,
    KEY_SET_VALUE, KEY_WOW64_64KEY, REG_SZ,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

const IFEO_ROOT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

/// Result of attempting to revert a Garud IFEO `Debugger` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IfeoCleanup {
    /// Garud's `Debugger` value was removed (and empty subkey cleaned if no other entries remained).
    Removed,
    /// No IFEO key or `Debugger` value existed for this executable.
    Absent,
    /// A non-Garud `Debugger` value was found and intentionally left untouched.
    SkippedThirdParty(String),
}

/// Deletes an IFEO `Debugger` value for `image_name` *only* when `is_owned`
/// confirms it belongs to Garud. Removes the IFEO subkey afterwards only if it
/// has no remaining subkeys or values.
pub fn delete_ifeo_debugger(
    image_name: &str,
    is_owned: impl Fn(&str) -> bool,
) -> Result<IfeoCleanup, String> {
    let subkey = format!("{IFEO_ROOT}\\{image_name}");
    let subkey_wide = wide(&subkey);
    let mut key: HKEY = ptr::null_mut();

    // SAFETY: `subkey_wide` is NUL-terminated UTF-16; `key` is a valid out pointer.
    let open_status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_wide.as_ptr(),
            0,
            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY,
            &mut key,
        )
    };
    if open_status == ERROR_FILE_NOT_FOUND {
        return Ok(IfeoCleanup::Absent);
    }
    if open_status != 0 {
        return Err(format!(
            "cannot open IFEO key for {image_name}: error {open_status} (administrator rights are required)"
        ));
    }

    let value_name = wide("Debugger");
    let mut buf_u16 = vec![0u16; 512];
    let mut val_type: u32 = 0;
    let mut byte_len = (buf_u16.len() * std::mem::size_of::<u16>()) as u32;
    // SAFETY: `key` is open; queries `Debugger` string into `buf_u16`.
    let q_status = unsafe {
        RegQueryValueExW(
            key,
            value_name.as_ptr(),
            ptr::null(),
            &mut val_type,
            buf_u16.as_mut_ptr().cast::<u8>(),
            &mut byte_len,
        )
    };
    if q_status == ERROR_FILE_NOT_FOUND {
        unsafe { RegCloseKey(key); }
        return Ok(IfeoCleanup::Absent);
    }
    if q_status != 0 && q_status != ERROR_MORE_DATA {
        unsafe { RegCloseKey(key); }
        return Err(format!(
            "cannot read IFEO Debugger for {image_name}: error {q_status}"
        ));
    }

    let chars = (byte_len as usize / 2).min(buf_u16.len());
    let end = buf_u16[..chars]
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(chars);
    let current = String::from_utf16_lossy(&buf_u16[..end]);

    if q_status == ERROR_MORE_DATA || !is_owned(&current) {
        unsafe { RegCloseKey(key); }
        return Ok(IfeoCleanup::SkippedThirdParty(current));
    }

    // SAFETY: ownership verified; remove only Garud's `Debugger` value.
    let del_status = unsafe { RegDeleteValueW(key, value_name.as_ptr()) };
    if del_status != 0 {
        unsafe { RegCloseKey(key); }
        return Err(format!(
            "cannot delete IFEO Debugger for {image_name}: error {del_status}"
        ));
    }

    // Remove the IFEO subkey only when completely empty.
    let mut subkeys: u32 = 0;
    let mut values: u32 = 0;
    let info_status = unsafe {
        RegQueryInfoKeyW(
            key,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            &mut subkeys,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut values,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    unsafe { RegCloseKey(key); }
    if info_status == 0 && subkeys == 0 && values == 0 {
        let _ = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, subkey_wide.as_ptr()) };
    }
    Ok(IfeoCleanup::Removed)
}

/// Points the IFEO Debugger value for `image_name` at `debugger_command`.
///
/// Windows then runs `debugger_command` instead of the app, which stops the
/// app from starting. Needs administrator rights on HKLM.
pub fn set_ifeo_debugger(image_name: &str, debugger_command: &str) -> Result<(), String> {
    let subkey = format!("{IFEO_ROOT}\\{image_name}");
    let subkey_wide = wide(&subkey);
    let mut key: HKEY = ptr::null_mut();

    // SAFETY: `subkey_wide` is NUL-terminated UTF-16; the other pointers are null or valid out pointers.
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_wide.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        )
    };
    if status != 0 {
        return Err(format!(
            "cannot open IFEO key for {image_name}: error {status} (administrator rights are required)"
        ));
    }

    let value_name = wide("Debugger");
    let data = wide(debugger_command);
    let data_bytes = (data.len() * std::mem::size_of::<u16>()) as u32;
    // SAFETY: `key` is an open registry key; `data` is a NUL-terminated UTF-16 REG_SZ buffer.
    let status = unsafe {
        RegSetValueExW(
            key,
            value_name.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr().cast::<u8>(),
            data_bytes,
        )
    };
    // SAFETY: `key` came from RegCreateKeyExW and is closed once.
    unsafe {
        RegCloseKey(key);
    }

    if status != 0 {
        return Err(format!(
            "cannot write IFEO Debugger for {image_name}: error {status}"
        ));
    }
    Ok(())
}
