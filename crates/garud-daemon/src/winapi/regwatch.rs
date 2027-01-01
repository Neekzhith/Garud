//! Read-only registry watchers for the privacy and tamper monitors.
//!
//! `RegNotifyChangeKeyValue` with a wait event gives change notifications.
//! All reads use `KEY_READ | KEY_NOTIFY`; nothing writes to the registry.

use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, WAIT_OBJECT_0};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegNotifyChangeKeyValue, RegOpenKeyExW,
    RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_READ,
    KEY_WOW64_64KEY, REG_DWORD, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_QWORD,
    REG_SZ,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

/// Which registry hive a watcher follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegRoot {
    Hkcu,
    Hklm,
}

impl RegRoot {
    fn handle(self) -> HKEY {
        match self {
            RegRoot::Hkcu => HKEY_CURRENT_USER,
            RegRoot::Hklm => HKEY_LOCAL_MACHINE,
        }
    }
}

/// One registry value read in read-only mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    String(String),
    U64(u64),
    Dword(u32),
}

const ERROR_MORE_DATA: u32 = 234;
const ERROR_NO_MORE_ITEMS: u32 = 259;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One open registry key. Dropping it closes the handle.
pub struct RegKey {
    handle: HKEY,
}

impl RegKey {
    /// Opens a subkey under HKCU or HKLM for read and change notification.
    pub fn open(root: RegRoot, subkey: &str) -> Option<Self> {
        let subkey_wide = wide(subkey);
        let mut handle: HKEY = ptr::null_mut();
        // SAFETY: `subkey_wide` is NUL-terminated UTF-16 and `handle` is a valid out pointer.
        let status = unsafe {
            RegOpenKeyExW(
                root.handle(),
                subkey_wide.as_ptr(),
                0,
                KEY_READ | KEY_NOTIFY | KEY_WOW64_64KEY,
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        Some(Self { handle })
    }

    /// Lists the names of the direct subkeys.
    pub fn subkeys(&self) -> Vec<String> {
        let mut names = Vec::new();
        let mut index: u32 = 0;
        loop {
            let mut buffer = [0u16; 256];
            let mut len = buffer.len() as u32;
            // SAFETY: buffer and length are valid for the call.
            let status = unsafe {
                RegEnumKeyExW(
                    self.handle,
                    index,
                    buffer.as_mut_ptr(),
                    &mut len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if status == ERROR_SUCCESS {
                names.push(String::from_utf16_lossy(&buffer[..len as usize]));
                index += 1;
            } else if status == ERROR_NO_MORE_ITEMS {
                break;
            } else if status == ERROR_MORE_DATA {
                index += 1;
            } else {
                break;
            }
        }
        names
    }

    /// Reads every value of the key. Unknown value types are skipped.
    pub fn values(&self) -> Vec<(String, RegValue)> {
        let mut values = Vec::new();
        let mut index: u32 = 0;
        loop {
            let mut name = [0u16; 512];
            let mut name_len = name.len() as u32;
            let mut data = vec![0u8; 4096];
            let mut data_len = data.len() as u32;
            let mut value_type: u32 = 0;
            // SAFETY: all buffers and lengths are valid for the call.
            let status = unsafe {
                RegEnumValueW(
                    self.handle,
                    index,
                    name.as_mut_ptr(),
                    &mut name_len,
                    ptr::null(),
                    &mut value_type,
                    data.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if status == ERROR_SUCCESS {
                let key = String::from_utf16_lossy(&name[..name_len as usize]);
                let bytes = &data[..data_len as usize];
                let parsed = match value_type {
                    REG_SZ => {
                        let units: Vec<u16> = bytes
                            .chunks_exact(2)
                            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                            .collect();
                        let end = units.iter().position(|ch| *ch == 0).unwrap_or(units.len());
                        Some(RegValue::String(String::from_utf16_lossy(&units[..end])))
                    }
                    REG_QWORD if bytes.len() >= 8 => {
                        let mut raw = [0u8; 8];
                        raw.copy_from_slice(&bytes[..8]);
                        Some(RegValue::U64(u64::from_le_bytes(raw)))
                    }
                    REG_DWORD if bytes.len() >= 4 => {
                        let mut raw = [0u8; 4];
                        raw.copy_from_slice(&bytes[..4]);
                        Some(RegValue::Dword(u32::from_le_bytes(raw)))
                    }
                    _ => None,
                };
                if let Some(parsed) = parsed {
                    values.push((key, parsed));
                }
                index += 1;
            } else if status == ERROR_MORE_DATA {
                index += 1;
            } else if status == ERROR_NO_MORE_ITEMS {
                break;
            } else {
                break;
            }
        }
        values
    }

    /// Reads one QWORD value by name.
    pub fn query_u64(&self, name: &str) -> Option<u64> {
        let name_wide = wide(name);
        let mut data = [0u8; 8];
        let mut data_len = data.len() as u32;
        let mut value_type: u32 = 0;
        // SAFETY: buffers and lengths are valid for the call.
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                name_wide.as_ptr(),
                ptr::null(),
                &mut value_type,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if status != ERROR_SUCCESS || data_len < 8 {
            return None;
        }
        Some(u64::from_le_bytes(data))
    }

    /// Waits up to `timeout_ms` for a change notification on this key.
    ///
    /// Returns `true` when a change fired, `false` on timeout or error.
    pub fn wait_change(&self, recursive: bool, timeout_ms: u32) -> bool {
        // SAFETY: CreateEventW with null attributes creates an unowned event.
        let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
        if event.is_null() {
            return false;
        }
        // SAFETY: key handle is live and event is a valid handle.
        let registered = unsafe {
            RegNotifyChangeKeyValue(
                self.handle,
                if recursive { 1 } else { 0 },
                REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                event,
                1,
            )
        };
        let changed = if registered == ERROR_SUCCESS {
            // SAFETY: `event` is a valid handle created above.
            unsafe { WaitForSingleObject(event, timeout_ms) == WAIT_OBJECT_0 }
        } else {
            false
        };
        // SAFETY: event is closed once.
        unsafe {
            CloseHandle(event);
        }
        changed
    }
}

impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: handle came from RegOpenKeyExW and is closed once.
        unsafe {
            RegCloseKey(self.handle);
        }
    }
}

/// One ConsentStore entry read from the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawConsentEntry {
    pub category: String,
    /// Subkey names under the category, in order (for example `NonPackaged`,
    /// then the encoded executable path).
    pub parts: Vec<String>,
    pub start_ft: u64,
    pub stop_ft: u64,
}

const CONSENT_ROOT: &str =
    r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";
const CONSENT_CATEGORIES: [&str; 3] = ["webcam", "microphone", "location"];

/// Reads every ConsentStore entry with a start time for one registry hive.
pub fn read_consent_entries(root: RegRoot) -> Vec<RawConsentEntry> {
    let mut entries = Vec::new();
    for category in CONSENT_CATEGORIES {
        let path = format!(r"{CONSENT_ROOT}\{category}");
        let Some(key) = RegKey::open(root, &path) else {
            continue;
        };
        collect_consent(&key, category, &mut Vec::new(), 0, &mut entries);
    }
    entries
}

fn collect_consent(
    key: &RegKey,
    category: &str,
    parts: &mut Vec<String>,
    depth: usize,
    out: &mut Vec<RawConsentEntry>,
) {
    let start_ft = key.query_u64("LastUsedTimeStart").unwrap_or(0);
    let stop_ft = key.query_u64("LastUsedTimeStop").unwrap_or(0);
    if start_ft > 0 && !parts.is_empty() {
        out.push(RawConsentEntry {
            category: category.to_string(),
            parts: parts.clone(),
            start_ft,
            stop_ft,
        });
    }
    if depth >= 3 {
        return;
    }
    for name in key.subkeys() {
        if let Some(child) = key.open_relative(&name) {
            parts.push(name);
            collect_consent(&child, category, parts, depth + 1, out);
            parts.pop();
        }
    }
}

impl RegKey {
    /// Opens a direct subkey using this key as the parent.
    fn open_relative(&self, name: &str) -> Option<Self> {
        let name_wide = wide(name);
        let mut handle: HKEY = ptr::null_mut();
        // SAFETY: both pointers are valid for the call.
        let status = unsafe {
            RegOpenKeyExW(
                self.handle,
                name_wide.as_ptr(),
                0,
                KEY_READ | KEY_NOTIFY | KEY_WOW64_64KEY,
                &mut handle,
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        Some(Self { handle })
    }
}

/// Reads string values of a key such as `...\CurrentVersion\Run`.
pub fn read_string_values(root: RegRoot, subkey: &str) -> Option<Vec<(String, String)>> {
    let key = RegKey::open(root, subkey)?;
    let mut out: Vec<(String, String)> = key
        .values()
        .into_iter()
        .filter_map(|(name, value)| match value {
            RegValue::String(text) => Some((name, text)),
            _ => None,
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Some(out)
}

