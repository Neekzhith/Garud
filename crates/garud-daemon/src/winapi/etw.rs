//! ETW process listener on `Microsoft-Windows-Kernel-Process`.
//!
//! ProcessStart (event 1) and ProcessStop (event 2) payloads are parsed for
//! PID, parent PID, session, image name, timestamps, and exit code. The
//! listener catches short-lived processes because events arrive from the
//! kernel, not from a poll loop.
//!
//! Creating a trace session needs administrator rights. On failure the caller
//! gets an error and the daemon keeps running.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::ptr;
use std::sync::mpsc::Sender;
use std::sync::OnceLock;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, WIN32_ERROR};
use windows_sys::Win32::Storage::FileSystem::{GetLogicalDriveStringsW, QueryDosDeviceW};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    CONTROLTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    PROCESSTRACE_HANDLE, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};

const SESSION_NAME: &str = "GarudKernelProcess";
const KERNEL_PROCESS_PROVIDER: GUID =
    GUID::from_u128(0x22fb_2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const WINEVENT_KEYWORD_PROCESS: u64 = 0x10;
const PROCESS_START_ID: u16 = 1;
const PROCESS_STOP_ID: u16 = 2;

/// One parsed process event from ETW.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwProcessEvent {
    Start {
        pid: u32,
        parent_pid: u32,
        session_id: u32,
        image_name: String,
        start_time_ms: i64,
    },
    Stop {
        pid: u32,
        exit_code: Option<i64>,
        end_time_ms: i64,
    },
}

/// Parsed ProcessStart payload fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStart {
    pub pid: u32,
    pub parent_pid: u32,
    pub session_id: u32,
    pub image_name: String,
    pub create_time_ms: i64,
}

/// Parsed ProcessStop payload fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedStop {
    pub pid: u32,
    pub exit_code: i64,
    pub exit_time_ms: i64,
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn align(&mut self, alignment: usize) {
        let mask = alignment.saturating_sub(1);
        self.pos = (self.pos + mask) & !mask;
    }

    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.take(8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    /// ETW `win:UnicodeString`: a NUL-terminated UTF-16LE string (no length prefix).
    fn unicode_string(&mut self) -> Option<String> {
        let rem = self.data.get(self.pos..)?;
        let mut units = Vec::new();
        let mut consumed = 0usize;
        let mut found_nul = false;
        for chunk in rem.chunks_exact(2) {
            let unit = u16::from_le_bytes([chunk[0], chunk[1]]);
            consumed += 2;
            if unit == 0 {
                found_nul = true;
                break;
            }
            units.push(unit);
        }
        if !found_nul && rem.len() % 2 != 0 {
            return None;
        }
        self.pos += consumed;
        Some(String::from_utf16_lossy(&units))
    }

    /// Skips a binary SID: 8-byte header (`Revision = 1`, `SubAuthorityCount <= 15`)
    /// plus 4 bytes per sub-authority.
    fn skip_sid(&mut self, aligned: bool) -> Option<()> {
        if aligned {
            self.align(4);
        }
        let rev = *self.data.get(self.pos)?;
        let sub_count = *self.data.get(self.pos.checked_add(1)?)? as usize;
        if rev != 1 || !(1..=15).contains(&sub_count) {
            return None;
        }
        self.take(8 + sub_count * 4)?;
        Some(())
    }
}

fn filetime_to_unix_ms(ticks: u64) -> i64 {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    if ticks <= EPOCH_DIFF {
        0
    } else {
        ((ticks - EPOCH_DIFF) / 10_000) as i64
    }
}

/// Parses a ProcessStart payload for immediate-mode event sources.
///
/// Layout per the provider manifest (`Microsoft-Windows-Kernel-Process`):
/// - v0: PID, CreateTime, ParentPID, SessionID, ImageName (NUL-terminated UTF-16LE)
/// - v1/v2: adds Flags before ImageName
/// - v3/v4: adds 64-bit sequence numbers, flags, elevation fields, and a SID
///   before ImageName. ETW payloads are packed, so packed parsing runs first
///   and 8-byte aligned layout is kept only as a fallback.
pub fn parse_start_payload(version: u8, data: &[u8]) -> Option<ParsedStart> {
    let mut r = Reader::new(data);
    let pid = r.u32()?;
    match version {
        0..=2 => {
            let create = r.u64()?;
            let parent_pid = r.u32()?;
            let session_id = r.u32()?;
            if version >= 1 {
                let _flags = r.u32()?;
            }
            let image_name = r.unicode_string()?;
            Some(ParsedStart {
                pid,
                parent_pid,
                session_id,
                image_name,
                create_time_ms: filetime_to_unix_ms(create),
            })
        }
        _ => {
            let parsed = parse_start_v3(&mut r, pid, false);
            if parsed.is_some() {
                return parsed;
            }
            let mut aligned = Reader::new(data);
            let pid = aligned.u32()?;
            parse_start_v3(&mut aligned, pid, true)
        }
    }
}

fn parse_start_v3(r: &mut Reader<'_>, pid: u32, aligned: bool) -> Option<ParsedStart> {
    if aligned {
        r.align(8);
    }
    let _process_sequence = r.u64()?;
    let create = r.u64()?;
    let parent_pid = r.u32()?;
    if aligned {
        r.align(8);
    }
    let _parent_sequence = r.u64()?;
    let session_id = r.u32()?;
    let _flags = r.u32()?;
    let _elevation_type = r.u32()?;
    let _is_elevated = r.u32()?;
    r.skip_sid(aligned)?;
    let image_name = r.unicode_string()?;
    Some(ParsedStart {
        pid,
        parent_pid,
        session_id,
        image_name,
        create_time_ms: filetime_to_unix_ms(create),
    })
}

/// Translates `\Device\HarddiskVolumeN\...` paths into DOS drive paths (`C:\...`)
/// using a cached `QueryDosDeviceW` table. Other paths are returned unchanged.
pub fn nt_to_dos_path(path: &str) -> String {
    if !path.starts_with('\\') {
        return path.to_string();
    }
    let lower = path.to_ascii_lowercase();
    if !lower.starts_with(r"\device\") {
        return path.to_string();
    }
    let mounts = DOS_DEVICE_MAP.get_or_init(query_dos_device_map);
    translate_nt_prefix(path, mounts)
}

static DOS_DEVICE_MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();

fn query_dos_device_map() -> Vec<(String, String)> {
    let mut drives_buf = [0u16; 512];
    // SAFETY: `drives_buf` is a valid writable UTF-16 buffer.
    let len = unsafe { GetLogicalDriveStringsW(drives_buf.len() as u32, drives_buf.as_mut_ptr()) };
    if len == 0 || (len as usize) > drives_buf.len() {
        return Vec::new();
    }

    let mut mounts = Vec::new();
    let slice = &drives_buf[..len as usize];
    for entry in slice.split(|ch| *ch == 0) {
        if entry.len() < 2 {
            continue;
        }
        // QueryDosDeviceW expects "C:" without the trailing backslash.
        let drive = String::from_utf16_lossy(&entry[..2]);
        let drive_wide = wide(&drive);
        let mut target = [0u16; 512];
        // SAFETY: `drive_wide` is NUL-terminated UTF-16; `target` is writable.
        let written =
            unsafe { QueryDosDeviceW(drive_wide.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if written == 0 {
            continue;
        }
        let end = target[..(written as usize).min(target.len())]
            .iter()
            .position(|ch| *ch == 0)
            .unwrap_or(0);
        if end == 0 {
            continue;
        }
        let nt_prefix = String::from_utf16_lossy(&target[..end]);
        if !nt_prefix.is_empty() {
            mounts.push((nt_prefix, drive));
        }
    }
    // Longest NT prefix first so Volume10 matches before Volume1.
    mounts.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
    mounts
}

fn translate_nt_prefix(path: &str, mounts: &[(String, String)]) -> String {
    let lower_path = path.to_ascii_lowercase();
    for (nt_prefix, dos_drive) in mounts {
        let lower_prefix = nt_prefix.to_ascii_lowercase();
        if lower_path.starts_with(&lower_prefix) {
            let rest = &path[nt_prefix.len()..];
            if rest.is_empty() || rest.starts_with('\\') {
                return format!("{dos_drive}{rest}");
            }
        }
    }
    path.to_string()
}

/// Clamps a parsed FILETIME-derived Unix ms timestamp to a sane window around
/// `header_ms` so malformed payload versions never write year-45000 timestamps
/// into `process_history`.
fn sanitize_event_time_ms(parsed_ms: i64, header_ms: i64) -> i64 {
    const MIN_VALID_UNIX_MS: i64 = 1_500_000_000_000; // July 2017
    const MAX_SKEW_MS: i64 = 3_600_000; // 1 hour
    if header_ms >= MIN_VALID_UNIX_MS {
        if parsed_ms >= MIN_VALID_UNIX_MS && parsed_ms.abs_diff(header_ms) <= MAX_SKEW_MS as u64 {
            parsed_ms
        } else {
            header_ms
        }
    } else if parsed_ms >= MIN_VALID_UNIX_MS && parsed_ms <= 4_000_000_000_000 {
        parsed_ms
    } else {
        0
    }
}

/// Parses a ProcessStop payload.
///
/// - v0/v1: PID, CreateTime, ExitTime, ExitCode
/// - v2: adds an 8-byte process sequence number before CreateTime (some Windows
///   builds omit it, so callers always sanity-check `exit_time_ms` against the
///   event header timestamp).
pub fn parse_stop_payload(version: u8, data: &[u8]) -> Option<ParsedStop> {
    let mut r = Reader::new(data);
    let pid = r.u32()?;
    if version >= 2 {
        r.align(8);
        let _sequence = r.u64()?;
    }
    let _create = r.u64()?;
    let exit_time = r.u64()?;
    let exit_code = r.u32()? as i32 as i64;
    Some(ParsedStop {
        pid,
        exit_code,
        exit_time_ms: filetime_to_unix_ms(exit_time),
    })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_properties(session_name: &[u16]) -> Vec<u8> {
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>() + session_name.len() * 2;
    let mut buffer = vec![0u8; props_size];
    // SAFETY: `buffer` is large enough for EVENT_TRACE_PROPERTIES plus the session name.
    unsafe {
        let props = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        (*props).Wnode.BufferSize = props_size as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 1; // QPC timestamps
        (*props).LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        (*props).LoggerNameOffset = size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        let name_ptr = buffer
            .as_mut_ptr()
            .add(size_of::<EVENT_TRACE_PROPERTIES>())
            .cast::<u16>();
        ptr::copy_nonoverlapping(session_name.as_ptr(), name_ptr, session_name.len());
    }
    buffer
}

/// An open ETW real-time session. Dropping it stops the session.
pub struct TraceSession {
    trace_handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
}

impl TraceSession {
    /// Starts the Garud kernel process session and enables the provider.
    pub fn start() -> io::Result<Self> {
        let name = wide(SESSION_NAME);
        let mut properties = build_properties(&name);
        let mut handle = CONTROLTRACE_HANDLE { Value: 0 };

        // SAFETY: `name` is NUL-terminated UTF-16 and `properties` is a valid properties buffer.
        let mut status = unsafe {
            StartTraceW(
                &mut handle,
                name.as_ptr(),
                properties.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
            )
        };

        if status == ERROR_ALREADY_EXISTS {
            // A stale session from a crashed run: stop it, then start fresh.
            let mut stop_props = build_properties(&name);
            // SAFETY: stop uses a fresh properties buffer; a zero handle addresses by name.
            unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE { Value: 0 },
                    name.as_ptr(),
                    stop_props.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            properties = build_properties(&name);
            // SAFETY: same valid pointers as the first call.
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

        // SAFETY: `handle` is a live trace handle; the provider GUID is a valid static reference.
        let enabled = unsafe {
            EnableTraceEx2(
                handle,
                &KERNEL_PROCESS_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                WINEVENT_KEYWORD_PROCESS,
                0,
                0,
                ptr::null(),
            )
        };
        if enabled != 0 {
            let session = Self { trace_handle: handle, name };
            drop(session);
            return Err(io::Error::from_raw_os_error(enabled as i32));
        }

        Ok(Self {
            trace_handle: handle,
            name,
        })
    }

    /// Consumes events until the session stops. Each event goes to `sender`.
    pub fn consume(self, sender: Sender<EtwProcessEvent>) -> io::Result<()> {
        let boxed_sender = Box::new(sender);
        // SAFETY: the pointer is reclaimed after ProcessTrace returns.
        let context = Box::into_raw(boxed_sender).cast::<c_void>();

        let mut logfile = EVENT_TRACE_LOGFILEW::default();
        logfile.LoggerName = self.name.as_ptr() as *mut u16;
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(event_callback);
        logfile.Context = context;

        // SAFETY: `logfile` is fully initialised and `self.name` outlives the call.
        let trace_handle: PROCESSTRACE_HANDLE = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == 0 || trace_handle.Value == u64::MAX {
            // SAFETY: reclaim the sender that was handed to the (failed) trace.
            unsafe {
                drop(Box::from_raw(context.cast::<Sender<EtwProcessEvent>>()));
            }
            return Err(io::Error::last_os_error());
        }

        let handles = [trace_handle];
        // SAFETY: `handles` holds one valid trace handle; null start/end times mean live mode.
        let status = unsafe { ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null()) };

        // SAFETY: close the consumer handle once and reclaim the sender box.
        unsafe {
            CloseTrace(trace_handle);
            drop(Box::from_raw(context.cast::<Sender<EtwProcessEvent>>()));
        }

        let error: WIN32_ERROR = status;
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error as i32));
        }
        Ok(())
    }
}

impl Drop for TraceSession {
    fn drop(&mut self) {
        let mut properties = build_properties(&self.name);
        // SAFETY: `properties` is a fresh valid buffer; `self.trace_handle` is ours.
        unsafe {
            ControlTraceW(
                self.trace_handle,
                self.name.as_ptr(),
                properties.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>(),
                EVENT_TRACE_CONTROL_STOP,
            );
        }
    }
}

unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if record.is_null() {
            return;
        }
        // SAFETY: ETW owns `record` for the duration of the callback.
        let record = unsafe { &*record };
        if record.UserContext.is_null() || record.UserData.is_null() || record.UserDataLength == 0 {
            return;
        }
        // SAFETY: ETW guarantees UserData points to UserDataLength bytes of payload.
        let data = unsafe {
            std::slice::from_raw_parts(
                record.UserData.cast::<u8>(),
                record.UserDataLength as usize,
            )
        };
        // SAFETY: Context was set to a leaked Sender<EtwProcessEvent> in `consume`.
        let sender = unsafe { &*record.UserContext.cast::<Sender<EtwProcessEvent>>() };
        let header = &record.EventHeader;
        let header_ms = if header.TimeStamp > 0 {
            filetime_to_unix_ms(header.TimeStamp as u64)
        } else {
            0
        };

        match header.EventDescriptor.Id {
            PROCESS_START_ID => {
                if let Some(parsed) = parse_start_payload(header.EventDescriptor.Version, data) {
                    let start_time_ms = sanitize_event_time_ms(parsed.create_time_ms, header_ms);
                    let _ = sender.send(EtwProcessEvent::Start {
                        pid: parsed.pid,
                        parent_pid: parsed.parent_pid,
                        session_id: parsed.session_id,
                        image_name: nt_to_dos_path(&parsed.image_name),
                        start_time_ms,
                    });
                }
            }
            PROCESS_STOP_ID => {
                if let Some(parsed) = parse_stop_payload(header.EventDescriptor.Version, data) {
                    let end_time_ms = sanitize_event_time_ms(parsed.exit_time_ms, header_ms);
                    let _ = sender.send(EtwProcessEvent::Stop {
                        pid: parsed.pid,
                        exit_code: Some(parsed.exit_code),
                        end_time_ms,
                    });
                }
            }
            _ => {}
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nul_utf16(text: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity((text.len() + 1) * 2);
        for unit in text.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn build_packed_v3_or_v4(pid: u32, parent_pid: u32, session_id: u32, rid: u32, path: &str, v4: bool) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&pid.to_le_bytes());
        payload.extend_from_slice(&1u64.to_le_bytes()); // ProcessSequenceNumber (packed at offset 4)
        payload.extend_from_slice(&0u64.to_le_bytes()); // CreateTime
        payload.extend_from_slice(&parent_pid.to_le_bytes()); // ParentProcessID
        payload.extend_from_slice(&2u64.to_le_bytes()); // ParentProcessSequenceNumber (packed at offset 24)
        payload.extend_from_slice(&session_id.to_le_bytes()); // SessionID
        payload.extend_from_slice(&0u32.to_le_bytes()); // Flags
        payload.extend_from_slice(&1u32.to_le_bytes()); // ProcessTokenElevationType
        payload.extend_from_slice(&0u32.to_le_bytes()); // ProcessTokenIsElevated
        // MandatoryLabel SID: S-1-16-<rid>
        payload.extend_from_slice(&[1u8, 1, 0, 0, 0, 0, 0, 16]);
        payload.extend_from_slice(&rid.to_le_bytes());
        payload.extend_from_slice(&nul_utf16(path)); // ImageName (NUL-terminated UTF-16LE)
        payload.extend_from_slice(&0x1234_5678u32.to_le_bytes()); // ImageChecksum
        payload.extend_from_slice(&0x8765_4321u32.to_le_bytes()); // TimeDateStamp
        payload.extend_from_slice(&nul_utf16("")); // PackageFullName
        payload.extend_from_slice(&nul_utf16("")); // PackageRelativeAppId
        if v4 {
            payload.extend_from_slice(&0u32.to_le_bytes()); // SecurityMitigations
        }
        payload
    }

    #[test]
    fn start_v1_payload_parses() {
        // 10_000_000 FILETIME ticks per second.
        let create_ticks: u64 = 116_444_736_000_000_000 + 1_700_000_000 * 10_000_000;
        let mut payload = Vec::new();
        payload.extend_from_slice(&4242u32.to_le_bytes());
        payload.extend_from_slice(&create_ticks.to_le_bytes());
        payload.extend_from_slice(&100u32.to_le_bytes());
        payload.extend_from_slice(&2u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&nul_utf16(r"C:\Windows\System32\cmd.exe"));
        let parsed = parse_start_payload(1, &payload).expect("parse v1");
        assert_eq!(parsed.pid, 4242);
        assert_eq!(parsed.parent_pid, 100);
        assert_eq!(parsed.session_id, 2);
        assert_eq!(parsed.image_name, r"C:\Windows\System32\cmd.exe");
        assert_eq!(parsed.create_time_ms, 1_700_000_000_000);
    }

    #[test]
    fn start_v3_and_v4_packed_short_long_and_empty_paths_parse() {
        let short_path = r"\Device\HarddiskVolume3\Windows\System32\conhost.exe";
        let long_path = r"\Device\HarddiskVolume3\Program Files (x86)\Microsoft\EdgeWebView\Application\159.0.4402.99\msedgewebview2.exe";

        for (ver, v4) in [(3u8, false), (4u8, true)] {
            // Short path (previously truncated to 46 chars "Device\...\conhos")
            let p_short = build_packed_v3_or_v4(777, 50, 1, 0x2000, short_path, v4);
            let parsed = parse_start_payload(ver, &p_short).expect("parse short");
            assert_eq!(parsed.pid, 777);
            assert_eq!(parsed.parent_pid, 50);
            assert_eq!(parsed.session_id, 1);
            assert_eq!(parsed.image_name, short_path);

            // Long path with Low integrity (previously jumped mid-path to "es (x86)\...\159.0.4402.")
            let p_long = build_packed_v3_or_v4(888, 60, 2, 0x1000, long_path, v4);
            let parsed = parse_start_payload(ver, &p_long).expect("parse long");
            assert_eq!(parsed.pid, 888);
            assert_eq!(parsed.image_name, long_path);

            // Empty ImageName
            let p_empty = build_packed_v3_or_v4(999, 70, 0, 0x4000, "", v4);
            let parsed = parse_start_payload(ver, &p_empty).expect("parse empty");
            assert_eq!(parsed.pid, 999);
            assert_eq!(parsed.image_name, "");
        }
    }

    #[test]
    fn start_v3_aligned_fallback_still_parses() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&777u32.to_le_bytes());
        payload.resize(8, 0); // align sequence number to 8
        payload.extend_from_slice(&1u64.to_le_bytes());
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&50u32.to_le_bytes());
        payload.resize(payload.len() + 4, 0);
        payload.extend_from_slice(&2u64.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[1u8, 1, 0, 0, 0, 0, 0, 16]);
        payload.extend_from_slice(&0x2000u32.to_le_bytes());
        payload.extend_from_slice(&nul_utf16(r"C:\Windows\System32\notepad.exe"));
        let parsed = parse_start_payload(3, &payload).expect("parse aligned fallback");
        assert_eq!(parsed.pid, 777);
        assert_eq!(parsed.image_name, r"C:\Windows\System32\notepad.exe");
    }

    #[test]
    fn nt_device_path_translates_longest_prefix_on_boundary() {
        let mounts = vec![
            (r"\Device\HarddiskVolume10".to_string(), "D:".to_string()),
            (r"\Device\HarddiskVolume1".to_string(), "C:".to_string()),
        ];
        assert_eq!(
            translate_nt_prefix(r"\Device\HarddiskVolume1\Windows\System32\cmd.exe", &mounts),
            r"C:\Windows\System32\cmd.exe"
        );
        assert_eq!(
            translate_nt_prefix(r"\Device\HarddiskVolume10\Tools\app.exe", &mounts),
            r"D:\Tools\app.exe"
        );
        assert_eq!(
            translate_nt_prefix(r"C:\Already\Dos.exe", &mounts),
            r"C:\Already\Dos.exe"
        );
        assert_eq!(translate_nt_prefix("", &mounts), "");
    }

    #[test]
    fn stop_v0_and_v2_payloads_parse() {
        let exit_ticks: u64 = 116_444_736_000_000_000 + 1_700_000_005 * 10_000_000;
        let mut v0 = Vec::new();
        v0.extend_from_slice(&99u32.to_le_bytes());
        v0.extend_from_slice(&0u64.to_le_bytes()); // create
        v0.extend_from_slice(&exit_ticks.to_le_bytes());
        v0.extend_from_slice(&7u32.to_le_bytes()); // exit code
        let parsed = parse_stop_payload(0, &v0).expect("parse stop v0");
        assert_eq!(parsed.pid, 99);
        assert_eq!(parsed.exit_code, 7);
        assert_eq!(parsed.exit_time_ms, 1_700_000_005_000);

        let mut v2 = Vec::new();
        v2.extend_from_slice(&123u32.to_le_bytes());
        v2.resize(8, 0);
        v2.extend_from_slice(&5u64.to_le_bytes());
        v2.extend_from_slice(&0u64.to_le_bytes());
        v2.extend_from_slice(&exit_ticks.to_le_bytes());
        v2.extend_from_slice(&0u32.to_le_bytes());
        let parsed = parse_stop_payload(2, &v2).expect("parse stop v2");
        assert_eq!(parsed.pid, 123);
        assert_eq!(parsed.exit_code, 0);
    }

    #[test]
    fn short_payload_is_rejected_without_panic() {
        assert!(parse_start_payload(3, &[1, 2, 3]).is_none());
        assert!(parse_stop_payload(2, &[]).is_none());
    }

    #[test]
    fn sanitize_event_time_clamps_corrupted_filetime_to_header() {
        let header = 1_798_542_503_581;
        // Year-45000 corrupted value from mismatched v2 offset must fall back to header.
        assert_eq!(sanitize_event_time_ms(1_371_861_466_793_319, header), header);
        // Valid near-header timestamp is preserved.
        assert_eq!(sanitize_event_time_ms(header - 120, header), header - 120);
        // Zero / pre-2017 timestamp falls back to header.
        assert_eq!(sanitize_event_time_ms(0, header), header);
    }
}
