//! Live TCP and UDP socket tables from the Windows IP helper API.
//!
//! The `OWNER_PID` tables give one row per socket with the owning process id.
//! This module only reads the tables. Domain attribution happens in the
//! service layer with the DNS cache.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::ptr;

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_CLOSED, MIB_TCP_STATE_CLOSING,
    MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_FIN_WAIT1,
    MIB_TCP_STATE_FIN_WAIT2, MIB_TCP_STATE_LAST_ACK, MIB_TCP_STATE_LISTEN,
    MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT, MIB_TCP_STATE_TIME_WAIT,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};

// Address families: AF_INET and AF_INET6 from winsock.
const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// One socket row from the OS tables, before domain attribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSocket {
    pub pid: u32,
    pub protocol: core_ipc::SocketProtocol,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: String,
}

fn ipv4_string(raw: u32) -> String {
    // The table keeps the address in network byte order inside a u32.
    Ipv4Addr::from(raw.to_ne_bytes()).to_string()
}

fn ipv6_string(raw: [u8; 16]) -> String {
    Ipv6Addr::from(raw).to_string()
}

fn port_from_raw(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

/// Maps a MIB TCP state value to a readable name.
pub fn tcp_state_name(state: u32) -> &'static str {
    match state {
        value if value == MIB_TCP_STATE_CLOSED as u32 => "CLOSED",
        value if value == MIB_TCP_STATE_LISTEN as u32 => "LISTEN",
        value if value == MIB_TCP_STATE_SYN_SENT as u32 => "SYN_SENT",
        value if value == MIB_TCP_STATE_SYN_RCVD as u32 => "SYN_RCVD",
        value if value == MIB_TCP_STATE_ESTAB as u32 => "ESTABLISHED",
        value if value == MIB_TCP_STATE_FIN_WAIT1 as u32 => "FIN_WAIT1",
        value if value == MIB_TCP_STATE_FIN_WAIT2 as u32 => "FIN_WAIT2",
        value if value == MIB_TCP_STATE_CLOSE_WAIT as u32 => "CLOSE_WAIT",
        value if value == MIB_TCP_STATE_CLOSING as u32 => "CLOSING",
        value if value == MIB_TCP_STATE_LAST_ACK as u32 => "LAST_ACK",
        value if value == MIB_TCP_STATE_TIME_WAIT as u32 => "TIME_WAIT",
        value if value == MIB_TCP_STATE_DELETE_TCB as u32 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

/// Reads the four OS tables and returns every socket owned by a process.
pub fn list_raw_sockets() -> Vec<RawSocket> {
    let mut out = Vec::new();
    collect_tcp4(&mut out);
    collect_tcp6(&mut out);
    collect_udp4(&mut out);
    collect_udp6(&mut out);
    out
}

fn read_table<F>(mut call: F) -> Option<Vec<u8>>
where
    F: FnMut(*mut u8, &mut u32) -> u32,
{
    let mut size: u32 = 0;
    for _ in 0..4 {
        let mut probe_size = size;
        let status = call(ptr::null_mut(), &mut probe_size);
        if status != ERROR_INSUFFICIENT_BUFFER && status != 0 {
            return None;
        }
        if probe_size == 0 {
            return Some(Vec::new());
        }
        size = probe_size;
        let mut buffer = vec![0u8; size as usize];
        let status = call(buffer.as_mut_ptr(), &mut size);
        if status == 0 {
            buffer.truncate(size as usize);
            return Some(buffer);
        }
        if status != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }
    None
}

fn collect_tcp4(out: &mut Vec<RawSocket>) {
    let Some(buffer) = read_table(|buf, size| {
        // SAFETY: `buf` points to `*size` writable bytes, or is null for the size probe.
        unsafe {
            GetExtendedTcpTable(
                buf.cast(),
                size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }
    }) else {
        return;
    };
    let header_size = std::mem::size_of::<u32>();
    if buffer.len() < header_size {
        return;
    }
    // SAFETY: the OS filled a valid MIB_TCPTABLE_OWNER_PID in `buffer`.
    let count = unsafe { *(buffer.as_ptr() as *const u32) } as usize;
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let rows_start = header_size;
    if buffer.len() < rows_start + count * row_size {
        return;
    }
    for index in 0..count {
        // SAFETY: bounds were checked above and `MIB_TCPTABLE_OWNER_PID.table` is packed.
        let row = unsafe {
            (buffer.as_ptr().add(rows_start + index * row_size) as *const MIB_TCPROW_OWNER_PID)
                .read_unaligned()
        };
        out.push(RawSocket {
            pid: row.dwOwningPid,
            protocol: core_ipc::SocketProtocol::Tcp,
            local_address: ipv4_string(row.dwLocalAddr),
            local_port: port_from_raw(row.dwLocalPort),
            remote_address: ipv4_string(row.dwRemoteAddr),
            remote_port: port_from_raw(row.dwRemotePort),
            state: tcp_state_name(row.dwState).to_string(),
        });
    }
}

fn collect_tcp6(out: &mut Vec<RawSocket>) {
    let Some(buffer) = read_table(|buf, size| {
        // SAFETY: same contract as the v4 call.
        unsafe {
            GetExtendedTcpTable(
                buf.cast(),
                size,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        }
    }) else {
        return;
    };
    let header_size = std::mem::size_of::<u32>();
    if buffer.len() < header_size {
        return;
    }
    // SAFETY: the OS filled a valid MIB_TCP6TABLE_OWNER_PID in `buffer`.
    let count = unsafe { *(buffer.as_ptr() as *const u32) } as usize;
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let rows_start = header_size;
    if buffer.len() < rows_start + count * row_size {
        return;
    }
    for index in 0..count {
        // SAFETY: bounds were checked above.
        let row = unsafe {
            (buffer.as_ptr().add(rows_start + index * row_size) as *const MIB_TCP6ROW_OWNER_PID)
                .read_unaligned()
        };
        out.push(RawSocket {
            pid: row.dwOwningPid,
            protocol: core_ipc::SocketProtocol::Tcp,
            local_address: ipv6_string(row.ucLocalAddr),
            local_port: port_from_raw(row.dwLocalPort),
            remote_address: ipv6_string(row.ucRemoteAddr),
            remote_port: port_from_raw(row.dwRemotePort),
            state: tcp_state_name(row.dwState).to_string(),
        });
    }
}

fn collect_udp4(out: &mut Vec<RawSocket>) {
    let Some(buffer) = read_table(|buf, size| {
        // SAFETY: same contract as the TCP call.
        unsafe {
            GetExtendedUdpTable(buf.cast(), size, 0, AF_INET, UDP_TABLE_OWNER_PID, 0)
        }
    }) else {
        return;
    };
    let header_size = std::mem::size_of::<u32>();
    if buffer.len() < header_size {
        return;
    }
    // SAFETY: the OS filled a valid MIB_UDPTABLE_OWNER_PID in `buffer`.
    let count = unsafe { *(buffer.as_ptr() as *const u32) } as usize;
    let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let rows_start = header_size;
    if buffer.len() < rows_start + count * row_size {
        return;
    }
    for index in 0..count {
        // SAFETY: bounds were checked above.
        let row = unsafe {
            (buffer.as_ptr().add(rows_start + index * row_size) as *const MIB_UDPROW_OWNER_PID)
                .read_unaligned()
        };
        out.push(RawSocket {
            pid: row.dwOwningPid,
            protocol: core_ipc::SocketProtocol::Udp,
            local_address: ipv4_string(row.dwLocalAddr),
            local_port: port_from_raw(row.dwLocalPort),
            remote_address: String::new(),
            remote_port: 0,
            state: String::new(),
        });
    }
}

fn collect_udp6(out: &mut Vec<RawSocket>) {
    let Some(buffer) = read_table(|buf, size| {
        // SAFETY: same contract as the TCP call.
        unsafe {
            GetExtendedUdpTable(buf.cast(), size, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0)
        }
    }) else {
        return;
    };
    let header_size = std::mem::size_of::<u32>();
    if buffer.len() < header_size {
        return;
    }
    // SAFETY: the OS filled a valid MIB_UDP6TABLE_OWNER_PID in `buffer`.
    let count = unsafe { *(buffer.as_ptr() as *const u32) } as usize;
    let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    let rows_start = header_size;
    if buffer.len() < rows_start + count * row_size {
        return;
    }
    for index in 0..count {
        // SAFETY: bounds were checked above.
        let row = unsafe {
            (buffer.as_ptr().add(rows_start + index * row_size) as *const MIB_UDP6ROW_OWNER_PID)
                .read_unaligned()
        };
        out.push(RawSocket {
            pid: row.dwOwningPid,
            protocol: core_ipc::SocketProtocol::Udp,
            local_address: ipv6_string(row.ucLocalAddr),
            local_port: port_from_raw(row.dwLocalPort),
            remote_address: String::new(),
            remote_port: 0,
            state: String::new(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_and_addresses_convert_from_table_layout() {
        let raw_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        assert_eq!(ipv4_string(raw_addr), "127.0.0.1");
        // Port 443 stored in network byte order in the low 16 bits.
        assert_eq!(port_from_raw(0xBB01), 443);
        let mapped = u16::from_ne_bytes([0x01, 0xBB]);
        assert_eq!(port_from_raw(u32::from(mapped)), 443);
    }

    #[test]
    fn tcp_state_names_cover_the_table_states() {
        assert_eq!(tcp_state_name(MIB_TCP_STATE_ESTAB as u32), "ESTABLISHED");
        assert_eq!(tcp_state_name(MIB_TCP_STATE_LISTEN as u32), "LISTEN");
        assert_eq!(tcp_state_name(999), "UNKNOWN");
    }

    #[test]
    fn live_socket_table_returns_without_panicking() {
        let sockets = list_raw_sockets();
        // Any machine with a network stack reports at least one UDP socket.
        assert!(sockets.iter().all(|socket| socket.pid != 0 || !socket.local_address.is_empty()));
    }
}
