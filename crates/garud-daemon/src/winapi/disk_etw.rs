//! Driver-free kernel ETW physical disk I/O listener (`DiskIo_TypeGroup1`).
//!
//! Uses a named Windows 8+ system logger session (`EVENT_TRACE_SYSTEM_LOGGER_MODE`
//! + `EVENT_TRACE_FLAG_DISK_IO`) so it never touches the single legacy
//! `NT Kernel Logger`. Captures exact physical NVMe/SSD read & write transfer
//! bytes per issuing thread/process — including `mmap` page-ins, `pagefile.sys`,
//! `System` (PID 4), protected processes, and short-lived processes.
//!
//! Requires administrator / LocalSystem rights. On failure the daemon falls back
//! gracefully to `GetProcessIoCounters`.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::ptr;
use std::sync::mpsc::Sender;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
    EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_DISK_IO,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    EVENT_TRACE_SYSTEM_LOGGER_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Threading::{
    GetProcessIdOfThread, OpenThread, THREAD_QUERY_LIMITED_INFORMATION,
};

const SESSION_NAME: &str = "GarudDisk";

/// Classic kernel `DiskIo` event provider GUID (`{3D6FA8D4-FE05-11D0-9DDA-00C04FD7BA7C}`).
const DISK_IO_GUID: GUID = GUID::from_u128(0x3d6f_a8d4_fe05_11d0_9dda_00c04fd7ba7c);
const OPCODE_DISK_READ: u8 = 10;
const OPCODE_DISK_WRITE: u8 = 11;

/// Parsed fields from a `DiskIo_TypeGroup1` payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedDiskIo {
    pub transfer_size: u64,
    pub issuing_thread_id: Option<u32>,
    pub is_write: bool,
}

/// Parses a 64-bit `DiskIo_TypeGroup1` payload (read opcode 10 / write opcode 11).
///
/// Field layout (64-bit Windows v2/v3):
/// - `0..4`   `DiskNumber: u32`
/// - `4..8`   `IrpFlags: u32`
/// - `8..12`  `TransferSize: u32`
/// - `12..16` `Reserved: u32`
/// - `16..24` `ByteOffset: u64`
/// - `24..32` `FileObject: u64`
/// - `32..40` `Irp: u64`
/// - `40..48` `HighResResponseTime: u64`
/// - `48..52` `IssuingThreadId: u32` (v3+)
pub fn parse_disk_io_payload(opcode: u8, data: &[u8]) -> Option<ParsedDiskIo> {
    let is_write = match opcode {
        OPCODE_DISK_READ => false,
        OPCODE_DISK_WRITE => true,
        _ => return None,
    };
    if data.len() < 12 {
        return None;
    }
    let transfer_size = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as u64;
    if transfer_size == 0 {
        return None;
    }
    let issuing_thread_id = if data.len() >= 52 {
        let tid = u32::from_le_bytes([data[48], data[49], data[50], data[51]]);
        (tid != 0 && tid != u32::MAX).then_some(tid)
    } else {
        None
    };
    Some(ParsedDiskIo {
        transfer_size,
        issuing_thread_id,
        is_write,
    })
}

/// Resolves an OS thread ID to its owning PID, returning `None` if the thread
/// already exited or access is denied.
pub fn resolve_pid_for_thread(tid: u32) -> Option<u32> {
    if tid == 0 || tid == u32::MAX {
        return None;
    }
    // SAFETY: `OpenThread` takes a thread id and returns a handle or null.
    let handle = unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, 0, tid) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: `handle` is live; closed immediately below.
    let pid = unsafe { GetProcessIdOfThread(handle) };
    unsafe {
        CloseHandle(handle);
    }
    (pid != 0).then_some(pid)
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_properties(session_name: &[u16]) -> Vec<u8> {
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>() + session_name.len() * 2;
    let mut buffer = vec![0u8; props_size];
    // SAFETY: `buffer` is sized for `EVENT_TRACE_PROPERTIES` + NUL-terminated name.
    unsafe {
        let props = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        (*props).Wnode.BufferSize = props_size as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 1; // QPC clock
        (*props).BufferSize = 16; // 16 KiB buffers: brisk flush with burst headroom
        (*props).MinimumBuffers = 4;
        (*props).MaximumBuffers = 64;
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        (*props).EnableFlags = EVENT_TRACE_FLAG_DISK_IO;
        (*props).FlushTimer = 1; // 1s fallback max latency
        (*props).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let name_ptr = buffer
            .as_mut_ptr()
            .add(size_of::<EVENT_TRACE_PROPERTIES>())
            .cast::<u16>();
        ptr::copy_nonoverlapping(session_name.as_ptr(), name_ptr, session_name.len());
    }
    buffer
}

/// Forces Windows to flush any buffered `GarudDisk` events immediately so the
/// 1 s sampler attributes Disk spikes to the exact same tick as `PDH`.
pub fn flush_session() {
    let name = wide(SESSION_NAME);
    let mut props = build_properties(&name);
    // SAFETY: zero handle addresses the named session for `EVENT_TRACE_CONTROL_FLUSH`.
    unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            name.as_ptr(),
            props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            EVENT_TRACE_CONTROL_FLUSH,
        );
    }
}

/// Real-time ETW system logger session streaming physical `DiskIo` events.
pub struct DiskTraceSession {
    trace_handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
}

impl DiskTraceSession {
    pub fn start() -> io::Result<Self> {
        let name = wide(SESSION_NAME);
        let mut properties = build_properties(&name);
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };

        // SAFETY: `name` is NUL-terminated UTF-16 and `properties` is valid.
        let mut status = unsafe {
            StartTraceW(
                &mut handle,
                name.as_ptr(),
                properties.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };

        if status == ERROR_ALREADY_EXISTS {
            let mut stop_props = build_properties(&name);
            unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE { Value: 0 },
                    name.as_ptr(),
                    stop_props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            properties = build_properties(&name);
            status = unsafe {
                StartTraceW(
                    &mut handle,
                    name.as_ptr(),
                    properties.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                )
            };
        }

        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }

        Ok(Self {
            trace_handle: handle,
            name,
        })
    }

    /// Consumes events until the session stops. Raw `(tid, header_pid, bytes, is_write)`
    /// tuples are resolved off the ETW callback thread so kernel buffers never stall.
    pub fn consume(self, sender: Sender<(Option<u32>, u32, u64, bool)>) -> io::Result<()> {
        let boxed = Box::new(sender);
        let context = Box::into_raw(boxed).cast::<c_void>();

        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        logfile.LoggerName = self.name.as_ptr() as *mut u16;
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(event_callback);
        logfile.Context = context;

        // SAFETY: `logfile` is initialized and `self.name` outlives the call.
        let trace_handle: PROCESSTRACE_HANDLE = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == 0 || trace_handle.Value == u64::MAX {
            unsafe {
                drop(Box::from_raw(
                    context.cast::<Sender<(Option<u32>, u32, u64, bool)>>(),
                ));
            }
            return Err(io::Error::last_os_error());
        }

        let handles = [trace_handle];
        let status = unsafe { ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null()) };
        unsafe {
            CloseTrace(trace_handle);
            drop(Box::from_raw(
                context.cast::<Sender<(Option<u32>, u32, u64, bool)>>(),
            ));
        }
        if status != 0 {
            Err(io::Error::from_raw_os_error(status as i32))
        } else {
            Ok(())
        }
    }
}

impl Drop for DiskTraceSession {
    fn drop(&mut self) {
        let mut stop_props = build_properties(&self.name);
        // SAFETY: stops our named `GarudDisk` session cleanly on shutdown.
        unsafe {
            ControlTraceW(
                self.trace_handle,
                self.name.as_ptr(),
                stop_props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if record.is_null() {
            return;
        }
        let record = unsafe { &*record };
        if !guid_eq(&record.EventHeader.ProviderId, &DISK_IO_GUID) {
            return;
        }
        if record.UserData.is_null() || record.UserDataLength == 0 || record.UserContext.is_null() {
            return;
        }
        let data = unsafe {
            std::slice::from_raw_parts(
                record.UserData.cast::<u8>(),
                record.UserDataLength as usize,
            )
        };
        let Some(parsed) = parse_disk_io_payload(record.EventHeader.EventDescriptor.Opcode, data)
        else {
            return;
        };
        let sender = unsafe { &*record.UserContext.cast::<Sender<(Option<u32>, u32, u64, bool)>>() };
        let header_pid = record.EventHeader.ProcessId;
        let _ = sender.send((
            parsed.issuing_thread_id,
            header_pid,
            parsed.transfer_size,
            parsed.is_write,
        ));
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_disk_io_read_and_write_payloads() {
        let mut buf = vec![0u8; 52];
        buf[8..12].copy_from_slice(&65_536u32.to_le_bytes()); // TransferSize = 64 KiB
        buf[48..52].copy_from_slice(&9912u32.to_le_bytes()); // IssuingThreadId = 9912

        let r = parse_disk_io_payload(OPCODE_DISK_READ, &buf).expect("parse read");
        assert_eq!(r.transfer_size, 65_536);
        assert_eq!(r.issuing_thread_id, Some(9912));
        assert!(!r.is_write);

        let w = parse_disk_io_payload(OPCODE_DISK_WRITE, &buf).expect("parse write");
        assert!(w.is_write);
        assert_eq!(w.transfer_size, 65_536);

        assert!(parse_disk_io_payload(12, &buf).is_none());
        assert!(parse_disk_io_payload(OPCODE_DISK_READ, &[0u8; 8]).is_none());
    }
}
