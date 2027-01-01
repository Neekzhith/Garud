//! Win32 sampling: system counters, PDH performance counters, and processes.
//!
//! Every function here is a thin wrapper over an inbox Windows API. Rate
//! computation (deltas between ticks) lives in `crate::sampler`.

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use core_ipc::{BatterySample, GpuAdapterSample, MemorySample};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Performance::{
    PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
    PdhGetFormattedCounterValue, PdhOpenQueryW, PDH_CSTATUS_NEW_DATA, PDH_CSTATUS_VALID_DATA,
    PDH_FMT_COUNTERVALUE, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY,
    PDH_MORE_DATA,
};
use windows_sys::Win32::System::ProcessStatus::{
    GetPerformanceInfo, GetProcessMemoryInfo, PERFORMANCE_INFORMATION, PROCESS_MEMORY_COUNTERS,
    PROCESS_MEMORY_COUNTERS_EX,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    GetProcessIoCounters, GetProcessTimes, GetSystemTimes, OpenProcess, IO_COUNTERS,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
};

const GPU_ENGINE_UTIL: &str = r"\GPU Engine(*)\Utilization Percentage";
const GPU_MEM_USED: &str = r"\GPU Adapter Memory(*)\Dedicated Usage";
const THERMAL_ZONE_TEMP: &str = r"\Thermal Zone Information(*)\Temperature";
const DISK_READ_BPS: &str = r"\PhysicalDisk(_Total)\Disk Read Bytes/sec";
const DISK_WRITE_BPS: &str = r"\PhysicalDisk(_Total)\Disk Write Bytes/sec";

/// Raw cumulative 100 ns counters for one logical processor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoreCpuRaw {
    pub idle_100ns: u64,
    pub kernel_100ns: u64,
    pub user_100ns: u64,
}

/// One raw system sample. CPU and network fields are cumulative and need a delta.
#[derive(Debug, Clone, Default)]
pub struct SystemRaw {
    pub idle_100ns: u64,
    pub kernel_100ns: u64,
    pub user_100ns: u64,
    pub per_core_cpu: Vec<CoreCpuRaw>,
    pub memory: MemorySample,
    pub gpu_percent: Option<f32>,
    pub vram_used_bytes: Option<u64>,
    pub vram_total_bytes: Option<u64>,
    pub gpu_temp_c: Option<f32>,
    pub gpu_adapters: Vec<GpuAdapterSample>,
    pub gpu_pid_util: Vec<Vec<(u32, f32)>>,
    pub package_temp_c: Option<f32>,
    pub disk_temp_c: Option<f32>,
    pub disk_read_bytes_per_sec: u64,
    pub disk_write_bytes_per_sec: u64,
    pub net_in_bytes: u64,
    pub net_out_bytes: u64,
    pub battery: BatterySample,
}

/// One raw process sample. CPU and I/O fields are cumulative and need a delta.
#[derive(Debug, Clone)]
pub struct ProcessRaw {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub creation_time_ms: i64,
    pub cpu_time_100ns: u64,
    pub ram_bytes: u64,
    pub private_bytes: Option<u64>,
    pub is_suspended: bool,
    pub io_read_bytes: u64,
    pub io_write_bytes: u64,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn filetime_ticks(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

fn filetime_unix_ms(ft: FILETIME) -> i64 {
    const EPOCH_DIFF: u64 = 116_444_736_000_000_000;
    let ticks = filetime_ticks(ft);
    if ticks <= EPOCH_DIFF {
        0
    } else {
        ((ticks - EPOCH_DIFF) / 10_000) as i64
    }
}

fn add_counter(query: PDH_HQUERY, path: &str) -> Option<PDH_HCOUNTER> {
    let path = wide(path);
    let mut counter: PDH_HCOUNTER = ptr::null_mut();
    // SAFETY: `path` is a NUL-terminated UTF-16 string that outlives the call;
    // `counter` is a valid out pointer for one PDH_HCOUNTER.
    let status = unsafe { PdhAddEnglishCounterW(query, path.as_ptr(), 0, &mut counter) };
    if status == 0 && !counter.is_null() {
        Some(counter)
    } else {
        None
    }
}

/// Holds the PDH query and the rate counters that need two samples.
pub struct SystemProbe {
    query: PDH_HQUERY,
    gpu_util: Option<PDH_HCOUNTER>,
    gpu_mem_used: Option<PDH_HCOUNTER>,
    thermal: Option<PDH_HCOUNTER>,
    disk_read: Option<PDH_HCOUNTER>,
    disk_write: Option<PDH_HCOUNTER>,
    hardware_gpus: Vec<crate::winapi::gpu::HardwareAdapter>,
}

impl SystemProbe {
    pub fn new() -> Self {
        let hardware_gpus = crate::winapi::gpu::enumerate_hardware_adapters();
        let mut query: PDH_HQUERY = ptr::null_mut();
        // SAFETY: null data source and user data are valid; `query` is a valid out pointer.
        let status = unsafe { PdhOpenQueryW(ptr::null(), 0, &mut query) };
        if status != 0 || query.is_null() {
            return Self {
                query: ptr::null_mut(),
                gpu_util: None,
                gpu_mem_used: None,
                thermal: None,
                disk_read: None,
                disk_write: None,
                hardware_gpus,
            };
        }

        let probe = Self {
            query,
            gpu_util: add_counter(query, GPU_ENGINE_UTIL),
            gpu_mem_used: add_counter(query, GPU_MEM_USED),
            thermal: add_counter(query, THERMAL_ZONE_TEMP),
            disk_read: add_counter(query, DISK_READ_BPS),
            disk_write: add_counter(query, DISK_WRITE_BPS),
            hardware_gpus,
        };

        // First collect primes the rate counters; the first read is usually invalid.
        for_once(&probe);
        probe
    }

    pub fn sample_with_options(&self, query_temps: bool, include_gpu_pids: bool) -> SystemRaw {
        let mut raw = SystemRaw::default();
        if self.query.is_null() {
            return raw;
        }

        // SAFETY: `self.query` is a live PDH query handle; PDH is thread-confined
        // to the sampler thread that owns this probe.
        let collect = unsafe { PdhCollectQueryData(self.query) };
        if collect != 0 {
            return raw;
        }

        raw.disk_read_bytes_per_sec = self
            .disk_read
            .and_then(single_value)
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0);
        raw.disk_write_bytes_per_sec = self
            .disk_write
            .and_then(single_value)
            .map(|v| v.max(0.0) as u64)
            .unwrap_or(0);

        let engine_items = self.gpu_util.map(array_named_values).unwrap_or_default();
        let mem_items = self.gpu_mem_used.map(array_named_values).unwrap_or_default();
        if !self.hardware_gpus.is_empty() {
            let (adapters, headline_util, used_b, limit_b, hottest_temp) =
                crate::winapi::gpu::aggregate_gpu_samples(
                    &self.hardware_gpus,
                    &engine_items,
                    &mem_items,
                    query_temps,
                );
            raw.gpu_adapters = adapters;
            raw.gpu_percent = Some(headline_util);
            raw.vram_used_bytes = Some(used_b);
            raw.vram_total_bytes = Some(limit_b);
            raw.gpu_temp_c = hottest_temp;
            if include_gpu_pids {
                raw.gpu_pid_util = crate::winapi::gpu::aggregate_gpu_pid_utilization(
                    &self.hardware_gpus,
                    &engine_items,
                );
            }
        } else if !engine_items.is_empty() {
            let sum: f64 = engine_items
                .into_iter()
                .map(|(_, v)| v)
                .filter(|v| v.is_finite() && *v > 0.0)
                .sum();
            raw.gpu_percent = Some(if sum > 0.0 { sum.min(100.0) as f32 } else { 0.0 });
        }
        if query_temps {
            if let Some(counter) = self.thermal {
                let values = array_values(counter);
                let hottest = values
                    .into_iter()
                    .filter(|kelvin| (200.0..=420.0).contains(kelvin))
                    .fold(f64::MIN, f64::max);
                if hottest > f64::MIN {
                    raw.package_temp_c = Some((hottest - 273.15) as f32);
                }
            }
            raw.disk_temp_c = super::disk_temp::max_disk_temp_c();
        }

        raw
    }
}

impl Drop for SystemProbe {
    fn drop(&mut self) {
        if !self.query.is_null() {
            // SAFETY: `self.query` came from PdhOpenQueryW and is closed once here.
            unsafe {
                PdhCloseQuery(self.query);
            }
        }
    }
}

/// Runs one priming collect during construction.
///
/// `SystemProbe` is not `Send` (it holds raw PDH handles) and stays on one thread.
fn for_once(probe: &SystemProbe) {
    // SAFETY: `probe.query` is a live PDH query handle.
    unsafe {
        PdhCollectQueryData(probe.query);
    }
}

fn single_value(counter: PDH_HCOUNTER) -> Option<f64> {
    if counter.is_null() {
        return None;
    }
    let mut value = PDH_FMT_COUNTERVALUE::default();
    // SAFETY: `counter` is a live PDH counter handle; `value` is a valid out pointer.
    let status = unsafe {
        PdhGetFormattedCounterValue(counter, PDH_FMT_DOUBLE, ptr::null_mut(), &mut value)
    };
    if status != 0 {
        return None;
    }
    if value.CStatus != PDH_CSTATUS_VALID_DATA && value.CStatus != PDH_CSTATUS_NEW_DATA {
        return None;
    }
    // SAFETY: the value was requested with PDH_FMT_DOUBLE, so the double member is active.
    Some(unsafe { value.Anonymous.doubleValue })
}

fn array_named_values(counter: PDH_HCOUNTER) -> Vec<(String, f64)> {
    if counter.is_null() {
        return Vec::new();
    }

    let mut size: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: a null buffer is the documented size query; `size` and `count` are valid out pointers.
    let status = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut size,
            &mut count,
            ptr::null_mut(),
        )
    };
    if (status != PDH_MORE_DATA && status != 0) || size == 0 || count == 0 {
        return Vec::new();
    }

    let words = (size as usize).div_ceil(size_of::<u64>());
    let mut buffer = vec![0u64; words];
    // SAFETY: `buffer` has `size` bytes and 8-byte alignment; PDH writes at most `size` bytes.
    let status = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut size,
            &mut count,
            buffer.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
        )
    };
    if status != 0 {
        return Vec::new();
    }

    let capacity = (words * size_of::<u64>()) / size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let item_count = (count as usize).min(capacity);
    let items = buffer.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let mut values = Vec::with_capacity(item_count);
    for index in 0..item_count {
        // SAFETY: index is below item_count; PDH initialised `count` items and valid `szName` pointers in `buffer`.
        let (name, value) = unsafe {
            let item = &*items.add(index);
            let name = if item.szName.is_null() {
                String::new()
            } else {
                let mut len = 0usize;
                while *item.szName.add(len) != 0 && len < 512 {
                    len += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(item.szName, len))
            };
            (name, item.FmtValue)
        };
        if value.CStatus == PDH_CSTATUS_VALID_DATA || value.CStatus == PDH_CSTATUS_NEW_DATA {
            // SAFETY: PDH_FMT_DOUBLE was requested, so the double member is active.
            values.push((name, unsafe { value.Anonymous.doubleValue }));
        }
    }
    values
}

fn array_values(counter: PDH_HCOUNTER) -> Vec<f64> {
    if counter.is_null() {
        return Vec::new();
    }

    let mut size: u32 = 0;
    let mut count: u32 = 0;
    // SAFETY: a null buffer is the documented size query; `size` and `count` are valid out pointers.
    let status = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut size,
            &mut count,
            ptr::null_mut(),
        )
    };
    if (status != PDH_MORE_DATA && status != 0) || size == 0 || count == 0 {
        return Vec::new();
    }

    // u64 storage gives the 8-byte alignment that PDH_FMT_COUNTERVALUE_ITEM_W needs.
    let words = (size as usize).div_ceil(size_of::<u64>());
    let mut buffer = vec![0u64; words];
    // SAFETY: `buffer` has `size` bytes and 8-byte alignment; PDH writes at most `size` bytes.
    let status = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut size,
            &mut count,
            buffer.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
        )
    };
    if status != 0 {
        return Vec::new();
    }

    let capacity = (words * size_of::<u64>()) / size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let item_count = (count as usize).min(capacity);
    let items = buffer.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    let mut values = Vec::with_capacity(item_count);
    for index in 0..item_count {
        // SAFETY: index is below item_count; PDH initialised `count` items in `buffer`.
        let value = unsafe {
            let item = &*items.add(index);
            item.FmtValue
        };
        if value.CStatus == PDH_CSTATUS_VALID_DATA || value.CStatus == PDH_CSTATUS_NEW_DATA {
            // SAFETY: PDH_FMT_DOUBLE was requested, so the double member is active.
            values.push(unsafe { value.Anonymous.doubleValue });
        }
    }
    values
}

fn system_cpu(raw: &mut SystemRaw) {
    let mut idle = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: three valid out pointers to stack FILETIME values.
    let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
    if ok != 0 {
        raw.idle_100ns = filetime_ticks(idle);
        raw.kernel_100ns = filetime_ticks(kernel);
        raw.user_100ns = filetime_ticks(user);
    }
    raw.per_core_cpu = query_per_core_cpu();
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SystemProcessorPerformanceInformation {
    idle_time: i64,
    kernel_time: i64,
    user_time: i64,
    dpc_time: i64,
    interrupt_time: i64,
    interrupt_count: u32,
    _pad: u32,
}

const _: () = assert!(size_of::<SystemProcessorPerformanceInformation>() == 48);

/// Queries cumulative per-logical-processor CPU times via
/// `NtQuerySystemInformation(SystemProcessorPerformanceInformation)` (no driver).
fn query_per_core_cpu() -> Vec<CoreCpuRaw> {
    const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: u32 = 8;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

    let mut count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 1024);
    for _ in 0..4 {
        let mut buf = vec![SystemProcessorPerformanceInformation::default(); count];
        let byte_len = (buf.len() * size_of::<SystemProcessorPerformanceInformation>()) as u32;
        let mut needed: u32 = 0;
        // SAFETY: `buf` is valid and aligned for `byte_len` bytes; `needed` is a valid out pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                byte_len,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            let needed_count =
                (needed as usize).div_ceil(size_of::<SystemProcessorPerformanceInformation>());
            count = needed_count.max(count.saturating_mul(2)).clamp(1, 1024);
            continue;
        }
        if status < 0 {
            return Vec::new();
        }
        let valid_count = if needed > 0 {
            (needed as usize / size_of::<SystemProcessorPerformanceInformation>()).min(buf.len())
        } else {
            buf.len()
        };
        return buf[..valid_count]
            .iter()
            .map(|entry| CoreCpuRaw {
                idle_100ns: entry.idle_time.max(0) as u64,
                kernel_100ns: entry.kernel_time.max(0) as u64,
                user_100ns: entry.user_time.max(0) as u64,
            })
            .collect();
    }
    Vec::new()
}

/// Sums `TotalInUse` pages across all entries in a `SYSTEM_PAGEFILE_INFORMATION`
/// buffer (information class `18`) and multiplies by `page_size`.
fn parse_pagefile_used_bytes(buf: &[u8], page_size: u64) -> u64 {
    let mut total_pages: u64 = 0;
    let mut off = 0usize;
    let mut guard = 0usize;
    while off + 16 <= buf.len() && guard < 64 {
        guard += 1;
        let next_off =
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let total_in_use =
            u32::from_le_bytes([buf[off + 8], buf[off + 9], buf[off + 10], buf[off + 11]]) as u64;
        total_pages = total_pages.saturating_add(total_in_use);
        if next_off == 0 {
            break;
        }
        let Some(next) = off.checked_add(next_off) else {
            break;
        };
        off = next;
    }
    total_pages.saturating_mul(page_size)
}

fn query_pagefile_used_bytes(page_size: u64) -> Option<u64> {
    const SYSTEM_PAGEFILE_INFORMATION: u32 = 18;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    let mut cap: usize = 4096;
    for _ in 0..4 {
        let mut buf = vec![0u8; cap];
        let mut needed: u32 = 0;
        // SAFETY: `buf` is valid for `cap` bytes; `needed` is a valid out pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PAGEFILE_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            cap = (needed as usize).saturating_add(1024).max(cap.saturating_mul(2));
            continue;
        }
        if status < 0 {
            return None;
        }
        let valid_len = if needed > 0 {
            (needed as usize).min(buf.len())
        } else {
            buf.len()
        };
        return Some(parse_pagefile_used_bytes(&buf[..valid_len], page_size));
    }
    None
}

fn system_memory() -> MemorySample {
    let mut status = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: `status` is a stack value with dwLength set as the API requires.
    let ok = unsafe { GlobalMemoryStatusEx(&mut status) };
    if ok == 0 {
        return MemorySample::default();
    }

    let mut memory = MemorySample {
        ram_used_bytes: status.ullTotalPhys.saturating_sub(status.ullAvailPhys),
        ram_total_bytes: status.ullTotalPhys,
        compressed_cached_bytes: 0,
        pagefile_used_bytes: 0,
    };

    let mut perf = PERFORMANCE_INFORMATION {
        cb: size_of::<PERFORMANCE_INFORMATION>() as u32,
        ..Default::default()
    };
    // SAFETY: `perf` has cb set; GetPerformanceInfo writes at most cb bytes.
    let ok = unsafe { GetPerformanceInfo(&mut perf, perf.cb) };
    if ok != 0 && perf.PageSize > 0 {
        let page = perf.PageSize as u64;
        memory.compressed_cached_bytes = (perf.SystemCache as u64).saturating_mul(page);
        // Report actual `pagefile.sys` backing usage (matching `Win32_PageFileUsage`),
        // not `CommitTotal - PhysicalUsed` which inflated Swap with reserved commit charge.
        memory.pagefile_used_bytes = query_pagefile_used_bytes(page).unwrap_or(0);
    }
    memory
}

/// Filters `GetIfTable2` rows to avoid summing stacked NDIS filter drivers
/// (WFP, QoS, Npcap, Virtual WiFi, Native WiFi) that mirror the same physical
/// NIC's `InOctets`/`OutOctets` (which previously inflated totals by 7×).
fn should_count_network_row(oper_up: bool, if_type: u32, flags: u8) -> bool {
    const IF_TYPE_TUNNEL: u32 = 131;
    let is_filter = (flags & 0x02) != 0;
    oper_up
        && !is_filter
        && if_type != IF_TYPE_SOFTWARE_LOOPBACK
        && if_type != IF_TYPE_TUNNEL
}

fn network_totals() -> (u64, u64) {
    let mut table: *mut MIB_IF_TABLE2 = ptr::null_mut();
    // SAFETY: GetIfTable2 allocates the table and writes its pointer to `table`.
    let status = unsafe { GetIfTable2(&mut table) };
    if status != 0 || table.is_null() {
        return (0, 0);
    }

    let mut hw_in: u64 = 0;
    let mut hw_out: u64 = 0;
    let mut hw_seen = false;
    let mut any_in: u64 = 0;
    let mut any_out: u64 = 0;
    // SAFETY: on success GetIfTable2 returns a valid MIB_IF_TABLE2 with NumEntries rows.
    unsafe {
        let rows = std::slice::from_raw_parts(
            (*table).Table.as_ptr(),
            (*table).NumEntries as usize,
        );
        for row in rows {
            let flags = row.InterfaceAndOperStatusFlags._bitfield;
            if should_count_network_row(row.OperStatus == IfOperStatusUp, row.Type, flags) {
                any_in = any_in.saturating_add(row.InOctets);
                any_out = any_out.saturating_add(row.OutOctets);
                if (flags & 0x01) != 0 {
                    hw_seen = true;
                    hw_in = hw_in.saturating_add(row.InOctets);
                    hw_out = hw_out.saturating_add(row.OutOctets);
                }
            }
        }
        FreeMibTable(table.cast::<c_void>());
    }
    if hw_seen {
        (hw_in, hw_out)
    } else {
        (any_in, any_out)
    }
}

fn battery() -> BatterySample {
    crate::winapi::power::read_battery_sample()
}

/// Fast aggregate-only system sample (optionally skipping thermal/D3DKMT temp queries and per-PID GPU extraction).
pub fn sample_system_fast(
    probe: &SystemProbe,
    query_temps: bool,
    include_gpu_pids: bool,
) -> SystemRaw {
    let mut raw = probe.sample_with_options(query_temps, include_gpu_pids);
    system_cpu(&mut raw);
    raw.memory = system_memory();
    let (net_in, net_out) = network_totals();
    raw.net_in_bytes = net_in;
    raw.net_out_bytes = net_out;
    raw.battery = battery();
    raw
}

fn process_name(entry: &PROCESSENTRY32W) -> String {
    let end = entry
        .szExeFile
        .iter()
        .position(|ch| *ch == 0)
        .unwrap_or(entry.szExeFile.len());
    String::from_utf16_lossy(&entry.szExeFile[..end])
}

fn read_process(entry: &PROCESSENTRY32W, suspended_pids: &HashSet<u32>) -> ProcessRaw {
    let pid = entry.th32ProcessID;
    let mut raw = ProcessRaw {
        pid,
        parent_pid: entry.th32ParentProcessID,
        name: process_name(entry),
        creation_time_ms: 0,
        cpu_time_100ns: 0,
        ram_bytes: 0,
        private_bytes: None,
        is_suspended: suspended_pids.contains(&pid),
        io_read_bytes: 0,
        io_write_bytes: 0,
    };

    // Memory counters need VM_READ; other fields work with query-limited rights.
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ;
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let mut handle = unsafe { OpenProcess(access, 0, pid) };
    if handle.is_null() {
        // SAFETY: same call with fewer rights.
        handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    }
    if handle.is_null() {
        return raw;
    }

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `handle` is live; the four FILETIME out pointers are valid stack values.
    let ok = unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
    };
    if ok != 0 {
        raw.creation_time_ms = filetime_unix_ms(creation);
        raw.cpu_time_100ns = filetime_ticks(kernel).saturating_add(filetime_ticks(user));
    }

    let mut counters = PROCESS_MEMORY_COUNTERS_EX {
        cb: size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        ..Default::default()
    };
    // SAFETY: `PROCESS_MEMORY_COUNTERS_EX` is layout-compatible with
    // `PROCESS_MEMORY_COUNTERS` when `cb` is set to its size.
    let ok = unsafe {
        GetProcessMemoryInfo(
            handle,
            (&mut counters as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        )
    };
    if ok != 0 {
        raw.ram_bytes = counters.WorkingSetSize as u64;
        raw.private_bytes = Some(counters.PrivateUsage as u64);
    }

    let mut io = IO_COUNTERS::default();
    // SAFETY: `handle` is live and `io` is a valid out pointer.
    let ok = unsafe { GetProcessIoCounters(handle, &mut io) };
    if ok != 0 {
        raw.io_read_bytes = io.ReadTransferCount;
        raw.io_write_bytes = io.WriteTransferCount;
    }

    // SAFETY: `handle` came from OpenProcess and is closed exactly once here.
    unsafe {
        CloseHandle(handle);
    }
    raw
}

/// One sample of every running process.
pub fn sample_processes() -> Vec<ProcessRaw> {
    let suspended_pids = query_suspended_pids();
    // SAFETY: TH32CS_SNAPPROCESS with PID 0 creates a process snapshot.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return Vec::new();
    }

    let mut processes = Vec::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `snapshot` is live and `entry` is a valid out pointer with dwSize set.
    let mut ok = unsafe { Process32FirstW(snapshot, &mut entry) };
    while ok != 0 {
        processes.push(read_process(&entry, &suspended_pids));
        // SAFETY: `snapshot` stays live for the whole walk.
        ok = unsafe { Process32NextW(snapshot, &mut entry) };
    }

    // SAFETY: `snapshot` came from CreateToolhelp32Snapshot and is closed once.
    unsafe {
        CloseHandle(snapshot);
    }
    processes
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQuerySystemInformation(
        info_class: u32,
        buffer: *mut c_void,
        buffer_len: u32,
        return_len: *mut u32,
    ) -> i32;
}

/// Returns PIDs whose threads are *all* in `Waiting (5)` with `WaitReason == Suspended (5)`.
fn query_suspended_pids() -> HashSet<u32> {
    const SYSTEM_PROCESS_INFORMATION: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;

    let mut cap: usize = 512 * 1024;
    for _ in 0..5 {
        let mut buf = vec![0u8; cap];
        let mut needed: u32 = 0;
        // SAFETY: `buf` is valid for `buf.len()` bytes; `needed` is a valid out pointer.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len() as u32,
                &mut needed,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            cap = (needed as usize).saturating_add(64 * 1024).max(cap.saturating_mul(2));
            continue;
        }
        if status < 0 {
            return HashSet::new();
        }
        let valid_len = if needed > 0 {
            (needed as usize).min(buf.len())
        } else {
            buf.len()
        };
        return parse_suspended_pids_x64(&buf[..valid_len]);
    }
    HashSet::new()
}

/// Bounds-checked parser for x64 `SYSTEM_PROCESS_INFORMATION` buffers.
#[cfg(target_arch = "x86_64")]
fn parse_suspended_pids_x64(buf: &[u8]) -> HashSet<u32> {
    const PROC_HEADER_SIZE: usize = 256;
    const THREAD_SIZE: usize = 80;
    const STATE_WAITING: u32 = 5;
    const WAIT_SUSPENDED: u32 = 5;

    let mut suspended = HashSet::new();
    let mut off = 0usize;
    let mut guard = 0usize;
    while off + PROC_HEADER_SIZE <= buf.len() && guard < 16_384 {
        guard += 1;
        let next_delta =
            u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let num_threads =
            u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]) as usize;
        let pid = usize::from_le_bytes([
            buf[off + 80],
            buf[off + 81],
            buf[off + 82],
            buf[off + 83],
            buf[off + 84],
            buf[off + 85],
            buf[off + 86],
            buf[off + 87],
        ]) as u32;

        if pid != 0 && pid != 4 && num_threads > 0 {
            let mut all_suspended = true;
            let threads_start = off + PROC_HEADER_SIZE;
            for i in 0..num_threads {
                let Some(t_off) = i.checked_mul(THREAD_SIZE).and_then(|d| threads_start.checked_add(d)) else {
                    all_suspended = false;
                    break;
                };
                if t_off + THREAD_SIZE > buf.len() {
                    all_suspended = false;
                    break;
                }
                let state = u32::from_le_bytes([
                    buf[t_off + 68],
                    buf[t_off + 69],
                    buf[t_off + 70],
                    buf[t_off + 71],
                ]);
                let reason = u32::from_le_bytes([
                    buf[t_off + 72],
                    buf[t_off + 73],
                    buf[t_off + 74],
                    buf[t_off + 75],
                ]);
                if state != STATE_WAITING || reason != WAIT_SUSPENDED {
                    all_suspended = false;
                    break;
                }
            }
            if all_suspended {
                suspended.insert(pid);
            }
        }

        if next_delta == 0 {
            break;
        }
        let Some(next) = off.checked_add(next_delta) else {
            break;
        };
        off = next;
    }
    suspended
}

#[cfg(not(target_arch = "x86_64"))]
fn parse_suspended_pids_x64(_buf: &[u8]) -> HashSet<u32> {
    HashSet::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_suspended_process_entry_from_synthetic_buffer() {
        // Two entries: PID 100 (1 suspended thread), PID 200 (1 running thread).
        let entry_len = 256 + 80;
        let mut buf = vec![0u8; entry_len * 2];

        // Entry 0: PID 100, 1 thread Waiting+Suspended
        buf[0..4].copy_from_slice(&(entry_len as u32).to_le_bytes());
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[80..88].copy_from_slice(&100usize.to_le_bytes());
        buf[256 + 68..256 + 72].copy_from_slice(&5u32.to_le_bytes());
        buf[256 + 72..256 + 76].copy_from_slice(&5u32.to_le_bytes());

        // Entry 1: PID 200, 1 thread Running (state=2)
        let o = entry_len;
        buf[o..o + 4].copy_from_slice(&0u32.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&1u32.to_le_bytes());
        buf[o + 80..o + 88].copy_from_slice(&200usize.to_le_bytes());
        buf[o + 256 + 68..o + 256 + 72].copy_from_slice(&2u32.to_le_bytes());

        let set = parse_suspended_pids_x64(&buf);
        assert!(set.contains(&100));
        assert!(!set.contains(&200));
    }

    #[test]
    fn should_count_network_row_skips_ndis_filters_loopback_and_tunnels() {
        // Real hardware Wi-Fi NIC (hw=1, flt=0, type=71).
        assert!(should_count_network_row(true, 71, 0x01));
        // Stacked NDIS filter drivers (hw=0, flt=1) must be excluded to prevent 7x inflation.
        assert!(!should_count_network_row(true, 71, 0x02));
        assert!(!should_count_network_row(true, 6, 0x03));
        // Loopback & tunnel & disconnected rows excluded.
        assert!(!should_count_network_row(true, IF_TYPE_SOFTWARE_LOOPBACK, 0x00));
        assert!(!should_count_network_row(true, 131, 0x00));
        assert!(!should_count_network_row(false, 71, 0x01));
        // Non-filter virtual NIC (e.g. VM) still counted if no hardware NIC exists.
        assert!(should_count_network_row(true, 6, 0x00));
    }

    #[test]
    fn parses_pagefile_info_buffer_sums_multiple_entries() {
        let mut buf = vec![0u8; 64];
        // Entry 0: next_offset=32, total_size=1024, total_in_use=100, peak=200
        buf[0..4].copy_from_slice(&32u32.to_le_bytes());
        buf[4..8].copy_from_slice(&1024u32.to_le_bytes());
        buf[8..12].copy_from_slice(&100u32.to_le_bytes());
        // Entry 1: next_offset=0, total_size=512, total_in_use=50
        buf[32..36].copy_from_slice(&0u32.to_le_bytes());
        buf[36..40].copy_from_slice(&512u32.to_le_bytes());
        buf[40..44].copy_from_slice(&50u32.to_le_bytes());
        assert_eq!(parse_pagefile_used_bytes(&buf, 4096), 150 * 4096);
        assert_eq!(parse_pagefile_used_bytes(&buf[..8], 4096), 0);
    }
}
