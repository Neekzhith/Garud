//! Directory change watcher built on `ReadDirectoryChangesW`.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY,
    FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One open directory handle for change notifications.
pub struct DirWatch {
    handle: HANDLE,
}

impl DirWatch {
    /// Opens a directory for recursive change notifications.
    pub fn open(path: &str) -> Option<Self> {
        let path_wide = wide(path);
        // SAFETY: `path_wide` is NUL-terminated UTF-16; other pointers are null.
        let handle = unsafe {
            CreateFileW(
                path_wide.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return None;
        }
        Some(Self { handle })
    }

    /// Blocks until a change occurs, then returns the changed file names.
    ///
    /// Returns `None` when the directory handle became invalid.
    pub fn next_change(&self, buffer: &mut [u8]) -> Option<Vec<String>> {
        let mut returned: u32 = 0;
        // SAFETY: handle is live and `buffer` is valid for its length.
        let ok = unsafe {
            ReadDirectoryChangesW(
                self.handle,
                buffer.as_mut_ptr().cast::<c_void>(),
                buffer.len() as u32,
                1,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE,
                &mut returned,
                ptr::null_mut(),
                None,
            )
        };
        if ok == 0 {
            return None;
        }
        let mut names = Vec::new();
        let mut offset = 0usize;
        let total = (returned as usize).min(buffer.len());
        while offset + 12 <= total {
            let next = u32::from_le_bytes([
                buffer[offset],
                buffer[offset + 1],
                buffer[offset + 2],
                buffer[offset + 3],
            ]) as usize;
            let name_len = u32::from_le_bytes([
                buffer[offset + 8],
                buffer[offset + 9],
                buffer[offset + 10],
                buffer[offset + 11],
            ]) as usize;
            let name_start = offset + 12;
            let name_end = (name_start + name_len).min(total);
            let units: Vec<u16> = buffer[name_start..name_end]
                .chunks_exact(2)
                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                .collect();
            if !units.is_empty() {
                names.push(String::from_utf16_lossy(&units));
            }
            if next == 0 {
                break;
            }
            offset += next;
            if next < 12 {
                break;
            }
        }
        Some(names)
    }
}

impl Drop for DirWatch {
    fn drop(&mut self) {
        // SAFETY: handle came from CreateFileW and is closed once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

const _: usize = size_of::<HANDLE>();
