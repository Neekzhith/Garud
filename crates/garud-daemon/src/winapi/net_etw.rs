//! ETW network listener: DNS answers and per-process byte counts.
//!
//! Two providers share one real-time session:
//! - `Microsoft-Windows-DNS-Client`, event 3008 (query completed), gives the
//!   queried name and the resolved addresses.
//! - `Microsoft-Windows-Kernel-Network`, data sent/received events, gives
//!   per-PID byte counts for TCP and UDP over IPv4 and IPv6.
//!
//! A trace session needs administrator rights. On failure the caller gets an
//! error and the daemon keeps running.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::net::IpAddr;
use std::ptr;
use std::sync::mpsc::Sender;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, CONTROLTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, TRACE_LEVEL_VERBOSE,
    WNODE_FLAG_TRACED_GUID,
};

const SESSION_NAME: &str = "GarudNetwork";
const DNS_PROVIDER: GUID = GUID::from_u128(0x1c95_126e_7eea_49a9_a3fe_a378b03ddb4d);
const KERNEL_NETWORK_PROVIDER: GUID =
    GUID::from_u128(0x7dd4_2a49_5329_4832_8dfd_43d979153a88);
const DNS_QUERY_COMPLETED_ID: u16 = 3008;

/// One parsed network event from ETW.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetEtwEvent {
    /// A DNS query completed with a name and zero or more IP addresses.
    Dns {
        query_name: String,
        addresses: Vec<String>,
    },
    /// One socket sent or received `bytes` for `pid`.
    Bytes { pid: u32, bytes: u64, outbound: bool },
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
        if alignment > 1 {
            let mask = alignment - 1;
            self.pos = (self.pos + mask) & !mask;
        }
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

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.take(8)?;
        Some(u64::from_le_bytes(bytes.try_into().ok()?))
    }

    /// ETW `win:UnicodeString`: a 2-byte byte length, then UTF-16LE units.
    fn unicode_string(&mut self) -> Option<String> {
        self.align(2);
        let len = self.u16()? as usize;
        if len == 0 {
            return Some(String::new());
        }
        if len % 2 != 0 {
            return None;
        }
        let bytes = self.take(len)?;
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        let end = units.iter().position(|ch| *ch == 0).unwrap_or(units.len());
        Some(String::from_utf16_lossy(&units[..end]))
    }
}

/// Splits a DNS result string into canonical IP addresses.
pub fn parse_dns_addresses(results: &str) -> Vec<String> {
    results
        .split(|ch: char| ch == ';' || ch == ',' || ch == ' ' || ch == '\t')
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
        .collect()
}

/// Parsed result of a DNS query completion event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDns {
    pub query_name: String,
    pub addresses: Vec<String>,
}

/// Parses a `Microsoft-Windows-DNS-Client` event 3008 payload.
///
/// Manifest order: QueryName (unicode), QueryType (u32), QueryOptions (u64),
/// QueryStatus (u32), QueryResults (unicode). Both natural alignment and a
/// packed layout are tried because align padding varies by provider version.
pub fn parse_dns_payload(data: &[u8]) -> Option<ParsedDns> {
    let aligned = parse_dns_inner(data, true);
    if aligned.is_some() {
        return aligned;
    }
    parse_dns_inner(data, false)
}

fn parse_dns_inner(data: &[u8], aligned: bool) -> Option<ParsedDns> {
    let mut r = Reader::new(data);
    let query_name = r.unicode_string()?;
    if aligned {
        r.align(4);
    }
    let _query_type = r.u32()?;
    if aligned {
        r.align(8);
    }
    let _query_options = r.u64()?;
    if aligned {
        r.align(4);
    }
    let query_status = r.u32()?;
    let results = r.unicode_string()?;
    if query_name.trim().is_empty() || query_status != 0 {
        return None;
    }
    Some(ParsedDns {
        query_name: query_name.trim().trim_end_matches('.').to_string(),
        addresses: parse_dns_addresses(&results),
    })
}

/// Parsed per-PID byte count from a Kernel-Network data event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBytes {
    pub pid: u32,
    pub bytes: u64,
    pub outbound: bool,
}

/// Returns `Some(outbound)` for the data sent/received event ids.
///
/// TCPv4 10/11, TCPv6 26/27, UDPv4 42/43, UDPv6 58/59.
pub fn direction_for_event(event_id: u16) -> Option<bool> {
    match event_id {
        10 | 26 | 42 | 58 => Some(true),
        11 | 27 | 43 | 59 => Some(false),
        _ => None,
    }
}

/// Returns `true` when an IPv4 address belongs to the `127.0.0.0/8` loopback range.
fn is_loopback_v4(addr: &[u8]) -> bool {
    addr.len() == 4 && addr[0] == 127
}

/// Returns `true` when an IPv6 address is `::1` or IPv4-mapped `::ffff:127.0.0.0/104`.
fn is_loopback_v6(addr: &[u8]) -> bool {
    if addr.len() != 16 {
        return false;
    }
    if addr[..15].iter().all(|&b| b == 0) && addr[15] == 1 {
        return true;
    }
    addr[..10].iter().all(|&b| b == 0) && addr[10] == 0xff && addr[11] == 0xff && addr[12] == 127
}

/// Parses a Kernel-Network data event (`PID`, `size`, and addresses).
///
/// Loopback traffic (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) is excluded
/// because `GetIfTable2` counts physical/external NIC octets only; counting
/// loopback IPC previously inflated per-app sums past the NIC total.
pub fn parse_bytes_payload(event_id: u16, data: &[u8]) -> Option<ParsedBytes> {
    let outbound = direction_for_event(event_id)?;
    let mut r = Reader::new(data);
    let pid = r.u32()?;
    let size = r.u32()?;
    match event_id {
        10 | 11 | 42 | 43 => {
            if let (Some(daddr), Some(saddr)) = (r.take(4), r.take(4)) {
                if is_loopback_v4(daddr) || is_loopback_v4(saddr) {
                    return None;
                }
            }
        }
        26 | 27 | 58 | 59 => {
            if let (Some(daddr), Some(saddr)) = (r.take(16), r.take(16)) {
                if is_loopback_v6(daddr) || is_loopback_v6(saddr) {
                    return None;
                }
            }
        }
        _ => {}
    }
    Some(ParsedBytes {
        pid,
        bytes: u64::from(size),
        outbound,
    })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn build_properties(session_name: &[u16]) -> Vec<u8> {
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>() + session_name.len() * 2;
    let mut buffer = vec![0u8; props_size];
    // SAFETY: `buffer` is large enough for EVENT_TRACE_PROPERTIES plus the name.
    unsafe {
        let props = buffer.as_mut_ptr().cast::<EVENT_TRACE_PROPERTIES>();
        (*props).Wnode.BufferSize = props_size as u32;
        (*props).Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        (*props).Wnode.ClientContext = 1;
        (*props).BufferSize = 16; // 16 KiB buffers: brisk flush with burst headroom
        (*props).MinimumBuffers = 4;
        (*props).MaximumBuffers = 64;
        (*props).FlushTimer = 1;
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

/// Forces Windows to flush any buffered `GarudNetwork` events immediately so
/// the 1 s sampler aligns per-PID network bytes with `GetIfTable2`.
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

/// An open ETW real-time session for DNS and network data events.
pub struct NetTraceSession {
    trace_handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
}

impl NetTraceSession {
    /// Starts the session and enables both providers.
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
            // SAFETY: zero handle addresses the session by name.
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

        let session = Self {
            trace_handle: handle,
            name,
        };
        for provider in [&DNS_PROVIDER, &KERNEL_NETWORK_PROVIDER] {
            // SAFETY: `handle` is a live trace handle; the provider GUID is static.
            let enabled = unsafe {
                EnableTraceEx2(
                    handle,
                    provider,
                    EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                    TRACE_LEVEL_VERBOSE as u8,
                    u64::MAX,
                    0,
                    0,
                    ptr::null(),
                )
            };
            if enabled != 0 {
                drop(session);
                return Err(io::Error::from_raw_os_error(enabled as i32));
            }
        }
        Ok(session)
    }

    /// Consumes events until the session stops. Each event goes to `sender`.
    pub fn consume(self, sender: Sender<NetEtwEvent>) -> io::Result<()> {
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
            // SAFETY: reclaim the sender box handed to the failed trace.
            unsafe {
                drop(Box::from_raw(context.cast::<Sender<NetEtwEvent>>()));
            }
            return Err(io::Error::last_os_error());
        }

        let handles = [trace_handle];
        // SAFETY: `handles` holds one valid handle; null times mean live mode.
        let status = unsafe { ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null()) };

        // SAFETY: close once and reclaim the sender box.
        unsafe {
            CloseTrace(trace_handle);
            drop(Box::from_raw(context.cast::<Sender<NetEtwEvent>>()));
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }
}

impl Drop for NetTraceSession {
    fn drop(&mut self) {
        let mut properties = build_properties(&self.name);
        // SAFETY: fresh properties buffer; handle belongs to this session.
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
        // SAFETY: ETW owns `record` for the callback duration.
        let record = unsafe { &*record };
        if record.UserContext.is_null() || record.UserData.is_null() || record.UserDataLength == 0 {
            return;
        }
        // SAFETY: ETW guarantees UserData points to UserDataLength payload bytes.
        let data = unsafe {
            std::slice::from_raw_parts(
                record.UserData.cast::<u8>(),
                record.UserDataLength as usize,
            )
        };
        // SAFETY: Context is the leaked Sender<NetEtwEvent> from `consume`.
        let sender = unsafe { &*record.UserContext.cast::<Sender<NetEtwEvent>>() };
        let event_id = record.EventHeader.EventDescriptor.Id;

        if event_id == DNS_QUERY_COMPLETED_ID {
            if let Some(parsed) = parse_dns_payload(data) {
                let _ = sender.send(NetEtwEvent::Dns {
                    query_name: parsed.query_name,
                    addresses: parsed.addresses,
                });
            }
        } else if let Some(parsed) = parse_bytes_payload(event_id, data) {
            let _ = sender.send(NetEtwEvent::Bytes {
                pid: parsed.pid,
                bytes: parsed.bytes,
                outbound: parsed.outbound,
            });
        }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unicode(text: &str) -> Vec<u8> {
        let units: Vec<u16> = text.encode_utf16().collect();
        let mut out = Vec::new();
        out.extend_from_slice(&((units.len() * 2) as u16).to_le_bytes());
        for unit in units {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn dns_payload(aligned: bool) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&unicode("example.com"));
        if aligned {
            payload.resize((payload.len() + 3) & !3, 0);
        }
        payload.extend_from_slice(&1u32.to_le_bytes()); // QueryType A
        if aligned {
            payload.resize((payload.len() + 7) & !7, 0);
        }
        payload.extend_from_slice(&0u64.to_le_bytes()); // QueryOptions
        if aligned {
            payload.resize((payload.len() + 3) & !3, 0);
        }
        payload.extend_from_slice(&0u32.to_le_bytes()); // QueryStatus success
        payload.extend_from_slice(&unicode("93.184.216.34;2606:2800:220:1:248:1893:25c8:1946"));
        payload
    }

    #[test]
    fn dns_3008_payload_parses_aligned_and_packed() {
        for aligned in [true, false] {
            let parsed = parse_dns_payload(&dns_payload(aligned)).expect("parse dns");
            assert_eq!(parsed.query_name, "example.com");
            assert_eq!(
                parsed.addresses,
                vec![
                    "93.184.216.34".to_string(),
                    "2606:2800:220:1:248:1893:25c8:1946".to_string()
                ]
            );
        }
    }

    #[test]
    fn failed_dns_query_is_ignored() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&unicode("missing.example"));
        payload.resize((payload.len() + 3) & !3, 0);
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.resize((payload.len() + 7) & !7, 0);
        payload.extend_from_slice(&0u64.to_le_bytes());
        payload.extend_from_slice(&9003u32.to_le_bytes()); // DNS status failure
        payload.extend_from_slice(&unicode(""));
        assert!(parse_dns_payload(&payload).is_none());
    }

    #[test]
    fn kernel_network_bytes_parse_for_send_and_receive() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&4242u32.to_le_bytes()); // PID
        payload.extend_from_slice(&1500u32.to_le_bytes()); // size
        payload.extend_from_slice(&[0u8; 12]); // rest of the row
        let sent = parse_bytes_payload(10, &payload).expect("parse tcpv4 sent");
        assert_eq!(sent.pid, 4242);
        assert_eq!(sent.bytes, 1500);
        assert!(sent.outbound);
        let recv = parse_bytes_payload(59, &payload).expect("parse udpv6 recv");
        assert!(!recv.outbound);
        assert!(parse_bytes_payload(12, &payload).is_none());
        assert!(parse_bytes_payload(10, &[1, 2, 3]).is_none());
    }

    #[test]
    fn kernel_network_filters_ipv4_and_ipv6_loopback() {
        // TCPv4 loopback 127.0.0.1 -> 127.0.0.1 must be dropped.
        let mut v4_loop = Vec::new();
        v4_loop.extend_from_slice(&1234u32.to_le_bytes());
        v4_loop.extend_from_slice(&4096u32.to_le_bytes());
        v4_loop.extend_from_slice(&[127, 0, 0, 1]);
        v4_loop.extend_from_slice(&[127, 0, 0, 1]);
        assert!(parse_bytes_payload(10, &v4_loop).is_none());

        // TCPv4 external 192.168.1.5 -> 93.184.216.34 must be kept.
        let mut v4_ext = Vec::new();
        v4_ext.extend_from_slice(&1234u32.to_le_bytes());
        v4_ext.extend_from_slice(&1400u32.to_le_bytes());
        v4_ext.extend_from_slice(&[93, 184, 216, 34]);
        v4_ext.extend_from_slice(&[192, 168, 1, 5]);
        let parsed = parse_bytes_payload(10, &v4_ext).expect("external v4 kept");
        assert_eq!(parsed.bytes, 1400);

        // TCPv6 ::1 and ::ffff:127.0.0.1 must be dropped.
        let mut v6_loop = Vec::new();
        v6_loop.extend_from_slice(&1234u32.to_le_bytes());
        v6_loop.extend_from_slice(&2048u32.to_le_bytes());
        v6_loop.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6_loop.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert!(parse_bytes_payload(26, &v6_loop).is_none());

        let mut v6_mapped_loop = Vec::new();
        v6_mapped_loop.extend_from_slice(&1234u32.to_le_bytes());
        v6_mapped_loop.extend_from_slice(&2048u32.to_le_bytes());
        v6_mapped_loop.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        v6_mapped_loop.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        assert!(parse_bytes_payload(58, &v6_mapped_loop).is_none());
    }
}
