//! System handle enumeration for the file-lock finder.
//!
//! Uses `NtQuerySystemInformation(SystemExtendedHandleInformation)` to list
//! every open handle, `NtQueryObject` to resolve names, and `DuplicateHandle`
//! with `DUPLICATE_CLOSE_SOURCE` for the confirmed unlock action.

use std::ffi::c_void;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, DuplicateHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FILE_TYPE_DISK, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcess, PROCESS_DUP_HANDLE,
};

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        info_class: u32,
        buffer: *mut c_void,
        buffer_len: u32,
        return_len: *mut u32,
    ) -> i32;
}

const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const HANDLE_ENTRY_SIZE: usize = 40;

/// One handle row from the system table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawHandle {
    /// Kernel object pointer. Equal values are the same open object.
    pub object: usize,
    pub pid: u32,
    pub handle: u64,
    pub type_index: u16,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Lists every system handle. Grows the buffer until the query fits.
pub fn list_handles() -> Result<Vec<RawHandle>, String> {
    let mut size: usize = 1 << 20;
    for _ in 0..8 {
        let mut buffer = vec![0u8; size];
        let mut needed: u32 = 0;
        // SAFETY: `buffer` is valid for `size` bytes; `needed` is a valid out pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                size as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            size = (size.saturating_mul(2)).max(needed as usize);
            continue;
        }
        if status < 0 {
            return Err(format!("NtQuerySystemInformation failed: 0x{:08X}", status as u32));
        }
        if buffer.len() < 16 {
            return Err("handle table buffer is too small".to_string());
        }
        // SAFETY: the OS filled the header; read unaligned through byte pointers.
        let count = unsafe { ptr::read_unaligned(buffer.as_ptr().cast::<usize>()) };
        let entries_start = 16usize;
        let max_entries = (buffer.len().saturating_sub(entries_start)) / HANDLE_ENTRY_SIZE;
        let count = count.min(max_entries);
        let mut handles = Vec::with_capacity(count);
        for index in 0..count {
            let base = entries_start + index * HANDLE_ENTRY_SIZE;
            // SAFETY: bounds checked by `max_entries`.
            let object = unsafe {
                ptr::read_unaligned(buffer.as_ptr().add(base).cast::<usize>())
            };
            // SAFETY: bounds checked by `max_entries`.
            let pid = unsafe {
                ptr::read_unaligned(buffer.as_ptr().add(base + 8).cast::<usize>())
            };
            // SAFETY: same checked entry layout.
            let handle = unsafe {
                ptr::read_unaligned(buffer.as_ptr().add(base + 16).cast::<usize>())
            };
            // SAFETY: type index is a u16 at offset 30 of the entry.
            let type_index = unsafe {
                ptr::read_unaligned(buffer.as_ptr().add(base + 30).cast::<u16>())
            };
            handles.push(RawHandle {
                object,
                pid: pid as u32,
                handle: handle as u64,
                type_index,
            });
        }
        return Ok(handles);
    }
    Err("handle table is too large to read".to_string())
}

/// An owned handle to the queried path, used to find its kernel object.
pub struct PathHandle {
    handle: HANDLE,
    raw: u64,
}

impl PathHandle {
    pub fn raw(&self) -> u64 {
        self.raw
    }
}

impl Drop for PathHandle {
    fn drop(&mut self) {
        // SAFETY: handle came from CreateFileW and is closed once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// Opens the target file or folder with share-all access for object discovery.
pub fn open_path_handle(path: &str) -> Option<PathHandle> {
    let path_wide = wide(path);
    // SAFETY: `path_wide` is NUL-terminated UTF-16; null parameters are allowed.
    let handle = unsafe {
        CreateFileW(
            path_wide.as_ptr(),
            0,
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
    Some(PathHandle {
        handle,
        raw: handle as usize as u64,
    })
}

/// Finds the object pointer and type index for one handle of one process.
pub fn object_of_handle(
    handles: &[RawHandle],
    pid: u32,
    raw_handle: u64,
) -> Option<(usize, u16)> {
    handles
        .iter()
        .find(|item| item.pid == pid && item.handle == raw_handle)
        .map(|item| (item.object, item.type_index))
}

/// An open process handle with duplicate rights, reused for one PID's handles.
pub struct DupProcess {
    handle: HANDLE,
}

impl Drop for DupProcess {
    fn drop(&mut self) {
        // SAFETY: handle came from OpenProcess and is closed once.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// Opens a process with `PROCESS_DUP_HANDLE`. Returns `None` when denied.
pub fn open_dup_process(pid: u32) -> Option<DupProcess> {
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let handle = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
    if handle.is_null() {
        None
    } else {
        Some(DupProcess { handle })
    }
}

fn identity_from_handle(handle: HANDLE) -> Option<(u32, u64)> {
    // Skip pipes, consoles, and devices: they share the File type index but
    // queries on them can block.
    // SAFETY: GetFileType only inspects the handle type and touches no memory.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return None;
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: handle is live and `info` is a valid out pointer.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return None;
    }
    let index = ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64;
    Some((info.dwVolumeSerialNumber, index))
}

fn duplicate_handle(process: &DupProcess, handle: u64) -> Option<HANDLE> {
    let mut duplicate: HANDLE = ptr::null_mut();
    // SAFETY: process is live with PROCESS_DUP_HANDLE; duplicate is an out pointer.
    let copied = unsafe {
        DuplicateHandle(
            process.handle,
            handle as usize as HANDLE,
            GetCurrentProcess(),
            &mut duplicate,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if copied == 0 || duplicate.is_null() {
        None
    } else {
        Some(duplicate)
    }
}

/// Reads the file identity of the probe handle: (volume serial, file index).
pub fn file_identity_of(probe: &PathHandle) -> Option<(u32, u64)> {
    identity_from_handle(probe.handle)
}

/// Cancellable probe worker so synchronous Named Pipe handles in other processes
/// cannot stall `GetFileType` / `GetFileInformationByHandle` indefinitely.
pub struct IdentityProber {
    tx: std::sync::mpsc::Sender<usize>,
    rx: std::sync::mpsc::Receiver<Option<(u32, u64)>>,
    thread_handle: HANDLE,
}

impl Drop for IdentityProber {
    fn drop(&mut self) {
        if !self.thread_handle.is_null() {
            // SAFETY: `thread_handle` came from `DuplicateHandle` and is closed once on drop.
            unsafe {
                CloseHandle(self.thread_handle);
            }
        }
    }
}

impl IdentityProber {
    pub fn new() -> Option<Self> {
        Self::spawn_worker()
    }

    fn spawn_worker() -> Option<Self> {
        let (tx, rx_work) = std::sync::mpsc::channel::<usize>();
        let (tx_done, rx) = std::sync::mpsc::channel::<Option<(u32, u64)>>();
        let (tx_tid, rx_tid) = std::sync::mpsc::channel::<usize>();

        std::thread::Builder::new()
            .name("handle-probe".into())
            .spawn(move || {
                let mut real_thread: HANDLE = ptr::null_mut();
                // SAFETY: duplicates pseudo-handle `GetCurrentThread()` into a real thread handle.
                let ok = unsafe {
                    DuplicateHandle(
                        GetCurrentProcess(),
                        GetCurrentThread(),
                        GetCurrentProcess(),
                        &mut real_thread,
                        0,
                        0,
                        DUPLICATE_SAME_ACCESS,
                    )
                };
                if tx_tid.send(if ok != 0 { real_thread as usize } else { 0 }).is_err() {
                    if !real_thread.is_null() {
                        // SAFETY: `real_thread` was created by `DuplicateHandle`.
                        unsafe {
                            CloseHandle(real_thread);
                        }
                    }
                    return;
                }

                while let Ok(raw_h) = rx_work.recv() {
                    let h = raw_h as HANDLE;
                    let ident = identity_from_handle(h);
                    // SAFETY: `h` came from `duplicate_handle` and is closed once after probing.
                    unsafe {
                        CloseHandle(h);
                    }
                    if tx_done.send(ident).is_err() {
                        break;
                    }
                }
            })
            .ok()?;

        let tid_usize = rx_tid.recv().ok()?;
        Some(Self {
            tx,
            rx,
            thread_handle: tid_usize as HANDLE,
        })
    }

    /// Probes the file identity of a handle inside `process`, aborting any stall >25 ms.
    pub fn file_identity_in(&mut self, process: &DupProcess, handle: u64) -> Option<(u32, u64)> {
        let duplicate = duplicate_handle(process, handle)?;
        if self.tx.send(duplicate as usize).is_err() {
            // SAFETY: send failed before worker took ownership; close here.
            unsafe {
                CloseHandle(duplicate);
            }
            return None;
        }
        match self.rx.recv_timeout(std::time::Duration::from_millis(25)) {
            Ok(ident) => ident,
            Err(_) => {
                if !self.thread_handle.is_null() {
                    // SAFETY: `thread_handle` is a live handle to the probe worker thread.
                    unsafe {
                        CancelSynchronousIo(self.thread_handle);
                    }
                }
                if self
                    .rx
                    .recv_timeout(std::time::Duration::from_millis(35))
                    .is_err()
                {
                    if let Some(fresh) = Self::spawn_worker() {
                        *self = fresh;
                    }
                }
                None
            }
        }
    }
}

/// Resolves the DOS path of a file handle inside an already opened process.
///
/// Uses `GetFinalPathNameByHandleW` instead of `NtQueryObject`, because the
/// latter can hang on synchronous pipe handles.
pub fn resolve_dos_path_in(process: &DupProcess, handle: u64) -> Option<String> {
    let duplicate = duplicate_handle(process, handle)?;
    let mut buffer = [0u16; 1024];
    // SAFETY: duplicate is a live handle and buffer is valid for 1024 UTF-16 units.
    let len = unsafe {
        GetFinalPathNameByHandleW(
            duplicate,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            0,
        )
    } as usize;
    // SAFETY: duplicate is closed once.
    unsafe {
        CloseHandle(duplicate);
    }
    if len == 0 || len >= buffer.len() {
        return None;
    }
    let path = String::from_utf16_lossy(&buffer[..len]);
    Some(path.trim_start_matches(r"\\?\").to_string())
}

/// Closes a handle inside another process with `DUPLICATE_CLOSE_SOURCE`.
pub fn close_remote_handle(pid: u32, handle: u64) -> Result<(), String> {
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let process = unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) };
    if process.is_null() {
        return Err(format!(
            "cannot open process {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    let mut duplicate: HANDLE = ptr::null_mut();
    // SAFETY: process is live with PROCESS_DUP_HANDLE; DUPLICATE_CLOSE_SOURCE
    // closes the source handle when the duplicate succeeds.
    let closed = unsafe {
        DuplicateHandle(
            process,
            handle as usize as HANDLE,
            GetCurrentProcess(),
            &mut duplicate,
            0,
            0,
            DUPLICATE_CLOSE_SOURCE,
        )
    };
    // SAFETY: process is closed once; duplicate, when returned, is closed once.
    unsafe {
        CloseHandle(process);
        if !duplicate.is_null() {
            CloseHandle(duplicate);
        }
    }
    if closed == 0 {
        return Err(format!(
            "cannot close handle in process {pid}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}



