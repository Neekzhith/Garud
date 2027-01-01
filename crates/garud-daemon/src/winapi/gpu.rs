//! Per-adapter GPU discovery (DXGI), PDH engine/VRAM aggregation, and
//! optional per-adapter temperature via D3DKMT.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::{size_of, transmute};
use std::ptr;

use core_ipc::GpuAdapterSample;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Luid {
    low_part: u32,
    high_part: i32,
}

#[repr(C)]
struct DxgiAdapterDesc1 {
    description: [u16; 128],
    vendor_id: u32,
    device_id: u32,
    sub_sys_id: u32,
    revision: u32,
    dedicated_video_memory: usize,
    dedicated_system_memory: usize,
    shared_system_memory: usize,
    adapter_luid: Luid,
    flags: u32,
}

#[repr(C)]
struct D3dkmtOpenAdapterFromLuid {
    adapter_luid: Luid,
    h_adapter: u32,
}

#[repr(C)]
struct D3dkmtCloseAdapter {
    h_adapter: u32,
}

#[repr(C)]
struct D3dkmtQueryAdapterInfo {
    h_adapter: u32,
    typ: u32,
    p_private_driver_data: *mut c_void,
    private_driver_data_size: u32,
}

#[repr(C)]
#[derive(Default)]
struct D3dkmtAdapterPerfData {
    physical_adapter_index: u32,
    memory_frequency: u64,
    max_memory_frequency: u64,
    max_memory_frequency_oc: u64,
    memory_bandwidth: u64,
    pcie_bandwidth: u64,
    fan_rpm: u32,
    power: u32,
    temperature: u32,
    power_state_override: u8,
}

const IID_IDXGI_FACTORY1: Guid = Guid {
    data1: 0x770a_ae78,
    data2: 0xf26f,
    data3: 0x4dba,
    data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
};

const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
const VENDOR_MICROSOFT: u32 = 0x1414;
const DEVICE_BASIC_RENDER: u32 = 0x008C;
const VENDOR_NVIDIA: u32 = 0x10DE;
const KMTQAITYPE_ADAPTERTYPE: u32 = 15;
const KMTQAITYPE_ADAPTERPERFDATA: u32 = 62;
const ADAPTERTYPE_SOFTWARE_DEVICE: u32 = 1 << 2;
const ADAPTERTYPE_HYBRID_DISCRETE: u32 = 1 << 4;
const ADAPTERTYPE_HYBRID_INTEGRATED: u32 = 1 << 5;

#[link(name = "dxgi")]
unsafe extern "system" {
    fn CreateDXGIFactory1(riid: *const Guid, pp_factory: *mut *mut c_void) -> i32;
}

#[link(name = "gdi32")]
unsafe extern "system" {
    fn D3DKMTOpenAdapterFromLuid(param: *mut D3dkmtOpenAdapterFromLuid) -> i32;
    fn D3DKMTQueryAdapterInfo(param: *const D3dkmtQueryAdapterInfo) -> i32;
    fn D3DKMTCloseAdapter(param: *const D3dkmtCloseAdapter) -> i32;
}

/// Hardware GPU adapter metadata discovered via DXGI.
#[derive(Debug, Clone)]
pub struct HardwareAdapter {
    pub index: u32,
    pub luid_high: i32,
    pub luid_low: u32,
    pub luid_key: String,
    pub name: String,
    pub is_discrete: bool,
    pub vram_total_bytes: u64,
}

fn format_luid(high: i32, low: u32) -> String {
    format!("0x{:08X}_0x{:08X}", high as u32, low)
}

unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        // SAFETY: `obj` is a valid COM interface pointer whose vtable slot 2 is `IUnknown::Release`.
        unsafe {
            let vtable = *(obj as *const *const *const c_void);
            let release: unsafe extern "system" fn(*mut c_void) -> u32 = transmute(*vtable.add(2));
            release(obj);
        }
    }
}

fn query_d3dkmt_type(luid: Luid) -> Option<u32> {
    let mut open = D3dkmtOpenAdapterFromLuid {
        adapter_luid: luid,
        h_adapter: 0,
    };
    // SAFETY: `open` is a stack struct with initialized LUID and out handle.
    let status = unsafe { D3DKMTOpenAdapterFromLuid(&mut open) };
    if status != 0 || open.h_adapter == 0 {
        return None;
    }

    let mut adapter_type: u32 = 0;
    let query = D3dkmtQueryAdapterInfo {
        h_adapter: open.h_adapter,
        typ: KMTQAITYPE_ADAPTERTYPE,
        p_private_driver_data: (&mut adapter_type as *mut u32).cast::<c_void>(),
        private_driver_data_size: size_of::<u32>() as u32,
    };
    // SAFETY: `open.h_adapter` is live and `adapter_type` is 4 bytes matching `D3DKMT_ADAPTERTYPE`.
    let q_status = unsafe { D3DKMTQueryAdapterInfo(&query) };
    let close = D3dkmtCloseAdapter {
        h_adapter: open.h_adapter,
    };
    // SAFETY: `open.h_adapter` is closed once here.
    unsafe {
        D3DKMTCloseAdapter(&close);
    }
    if q_status == 0 {
        Some(adapter_type)
    } else {
        None
    }
}

/// Queries per-adapter temperature in degrees Celsius via `KMTQAITYPE_ADAPTERPERFDATA`.
/// Returns `None` if unsupported or if the driver reports `0`.
pub fn query_adapter_temp_c(luid_high: i32, luid_low: u32) -> Option<f32> {
    let mut open = D3dkmtOpenAdapterFromLuid {
        adapter_luid: Luid {
            low_part: luid_low,
            high_part: luid_high,
        },
        h_adapter: 0,
    };
    // SAFETY: `open` is a valid stack struct with LUID and out handle.
    let status = unsafe { D3DKMTOpenAdapterFromLuid(&mut open) };
    if status != 0 || open.h_adapter == 0 {
        return None;
    }

    let mut perf = D3dkmtAdapterPerfData::default();
    let query = D3dkmtQueryAdapterInfo {
        h_adapter: open.h_adapter,
        typ: KMTQAITYPE_ADAPTERPERFDATA,
        p_private_driver_data: (&mut perf as *mut D3dkmtAdapterPerfData).cast::<c_void>(),
        private_driver_data_size: size_of::<D3dkmtAdapterPerfData>() as u32,
    };
    // SAFETY: `open.h_adapter` is live and `perf` matches `D3DKMT_ADAPTER_PERFDATA`.
    let q_status = unsafe { D3DKMTQueryAdapterInfo(&query) };
    let close = D3dkmtCloseAdapter {
        h_adapter: open.h_adapter,
    };
    // SAFETY: `open.h_adapter` is closed once here.
    unsafe {
        D3DKMTCloseAdapter(&close);
    }

    if q_status != 0 || perf.temperature == 0 {
        return None;
    }
    // WDK reports temperature in tenths of a degree Celsius (deci-Celsius).
    if (1..=1500).contains(&perf.temperature) {
        Some(perf.temperature as f32 / 10.0)
    } else {
        None
    }
}

/// Enumerates hardware GPU adapters via `IDXGIFactory1::EnumAdapters1`,
/// skipping software/basic-render drivers.
pub fn enumerate_hardware_adapters() -> Vec<HardwareAdapter> {
    let mut factory: *mut c_void = ptr::null_mut();
    // SAFETY: `IID_IDXGI_FACTORY1` is valid and `factory` receives the COM pointer.
    let hr = unsafe { CreateDXGIFactory1(&IID_IDXGI_FACTORY1, &mut factory) };
    if hr < 0 || factory.is_null() {
        return Vec::new();
    }

    let mut result = Vec::new();
    let mut enum_idx: u32 = 0;

    loop {
        let mut adapter: *mut c_void = ptr::null_mut();
        // SAFETY: `factory` is a valid `IDXGIFactory1` pointer; slot 12 is `EnumAdapters1`.
        let hr = unsafe {
            let vtable = *(factory as *const *const *const c_void);
            let enum_adapters1: unsafe extern "system" fn(
                *mut c_void,
                u32,
                *mut *mut c_void,
            ) -> i32 = transmute(*vtable.add(12));
            enum_adapters1(factory, enum_idx, &mut adapter)
        };
        enum_idx += 1;
        if hr < 0 || adapter.is_null() {
            break;
        }

        let mut desc = DxgiAdapterDesc1 {
            description: [0; 128],
            vendor_id: 0,
            device_id: 0,
            sub_sys_id: 0,
            revision: 0,
            dedicated_video_memory: 0,
            dedicated_system_memory: 0,
            shared_system_memory: 0,
            adapter_luid: Luid::default(),
            flags: 0,
        };
        // SAFETY: `adapter` is a valid `IDXGIAdapter1`; slot 10 is `GetDesc1`.
        let desc_hr = unsafe {
            let vtable = *(adapter as *const *const *const c_void);
            let get_desc1: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc1) -> i32 =
                transmute(*vtable.add(10));
            get_desc1(adapter, &mut desc)
        };
        // SAFETY: `adapter` is no longer needed once `GetDesc1` completes.
        unsafe {
            com_release(adapter);
        }

        if desc_hr < 0 {
            continue;
        }
        if (desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0
            || (desc.vendor_id == VENDOR_MICROSOFT && desc.device_id == DEVICE_BASIC_RENDER)
        {
            continue;
        }

        let adapter_type = query_d3dkmt_type(desc.adapter_luid);
        if adapter_type.is_some_and(|t| (t & ADAPTERTYPE_SOFTWARE_DEVICE) != 0) {
            continue;
        }

        let name_end = desc
            .description
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(desc.description.len());
        let name = String::from_utf16_lossy(&desc.description[..name_end])
            .trim()
            .to_string();

        let vram_total_bytes = desc.dedicated_video_memory as u64;
        let is_discrete = match adapter_type {
            Some(t) if (t & ADAPTERTYPE_HYBRID_DISCRETE) != 0 => true,
            Some(t) if (t & ADAPTERTYPE_HYBRID_INTEGRATED) != 0 => false,
            _ => desc.vendor_id == VENDOR_NVIDIA || vram_total_bytes > 1024 * 1024 * 1024,
        };

        let luid_high = desc.adapter_luid.high_part;
        let luid_low = desc.adapter_luid.low_part;
        result.push(HardwareAdapter {
            index: result.len() as u32,
            luid_high,
            luid_low,
            luid_key: format_luid(luid_high, luid_low),
            name,
            is_discrete,
            vram_total_bytes,
        });
    }

    // SAFETY: `factory` came from `CreateDXGIFactory1` and is released once here.
    unsafe {
        com_release(factory);
    }
    result
}

/// Parses `\GPU Engine(pid_X_luid_0xHIGH_0xLOW_phys_P_eng_E_...)` into
/// `(pid, luid_key, phys, eng)`.
pub fn parse_gpu_engine_instance_with_pid(instance: &str) -> Option<(u32, String, u32, u32)> {
    let pid_start = instance.find("pid_")? + "pid_".len();
    let after_pid = &instance[pid_start..];
    let luid_marker = after_pid.find("_luid_")?;
    let pid = after_pid[..luid_marker].parse::<u32>().ok()?;
    let (luid_key, phys, eng) = parse_gpu_engine_instance(instance)?;
    Some((pid, luid_key, phys, eng))
}

/// Parses `\GPU Engine(pid_X_luid_0xHIGH_0xLOW_phys_P_eng_E_...)` into
/// `(luid_key, phys, eng)`.
pub fn parse_gpu_engine_instance(instance: &str) -> Option<(String, u32, u32)> {
    let luid_start = instance.find("luid_0x")? + "luid_".len();
    let rest = &instance[luid_start..];
    let phys_marker = rest.find("_phys_")?;
    let luid_key = normalize_luid_key(&rest[..phys_marker])?;

    let after_phys = &rest[phys_marker + "_phys_".len()..];
    let eng_marker = after_phys.find("_eng_")?;
    let phys = after_phys[..eng_marker].parse::<u32>().ok()?;

    let after_eng = &after_phys[eng_marker + "_eng_".len()..];
    let eng_end = after_eng.find('_').unwrap_or(after_eng.len());
    let eng = after_eng[..eng_end].parse::<u32>().ok()?;

    Some((luid_key, phys, eng))
}

/// Parses `\GPU Adapter Memory(luid_0xHIGH_0xLOW_phys_P)` into `luid_key`.
pub fn parse_gpu_memory_luid(instance: &str) -> Option<String> {
    let luid_start = instance.find("luid_0x")? + "luid_".len();
    let rest = &instance[luid_start..];
    let end = rest.find("_phys_").unwrap_or(rest.len());
    normalize_luid_key(&rest[..end])
}

fn normalize_luid_key(raw: &str) -> Option<String> {
    let (hi_str, lo_str) = raw.split_once('_')?;
    let hi = u32::from_str_radix(hi_str.strip_prefix("0x").or_else(|| hi_str.strip_prefix("0X"))?, 16).ok()?;
    let lo = u32::from_str_radix(lo_str.strip_prefix("0x").or_else(|| lo_str.strip_prefix("0X"))?, 16).ok()?;
    Some(format!("0x{hi:08X}_0x{lo:08X}"))
}

/// Aggregates PDH GPU engine & dedicated memory samples per hardware adapter:
/// sums all PIDs per `(luid, phys, eng)` clamped to `100.0`, then takes the
/// maximum engine utilization as each adapter's headline `util_pct`.
pub fn aggregate_gpu_samples(
    adapters: &[HardwareAdapter],
    engine_items: &[(String, f64)],
    memory_items: &[(String, f64)],
    query_temps: bool,
) -> (Vec<GpuAdapterSample>, f32, u64, u64, Option<f32>) {
    let mut per_engine: HashMap<(String, u32, u32), f64> = HashMap::new();
    for (name, val) in engine_items {
        if !val.is_finite() || *val <= 0.0 {
            continue;
        }
        if let Some(key) = parse_gpu_engine_instance(name) {
            *per_engine.entry(key).or_insert(0.0) += *val;
        }
    }

    let mut max_util_by_luid: HashMap<String, f32> = HashMap::new();
    for ((luid, _phys, _eng), sum) in per_engine {
        let clamped = sum.clamp(0.0, 100.0) as f32;
        max_util_by_luid
            .entry(luid)
            .and_modify(|cur| *cur = cur.max(clamped))
            .or_insert(clamped);
    }

    let mut vram_used_by_luid: HashMap<String, u64> = HashMap::new();
    for (name, val) in memory_items {
        if !val.is_finite() || *val < 0.0 {
            continue;
        }
        if let Some(luid) = parse_gpu_memory_luid(name) {
            *vram_used_by_luid.entry(luid).or_insert(0) += *val as u64;
        }
    }

    let mut out = Vec::with_capacity(adapters.len());
    let mut headline_util: f32 = 0.0;
    let mut total_used_bytes: u64 = 0;
    let mut total_limit_bytes: u64 = 0;
    let mut hottest_temp: Option<f32> = None;

    for adapter in adapters {
        let util_pct = max_util_by_luid
            .get(&adapter.luid_key)
            .copied()
            .unwrap_or(0.0);
        let used_bytes = vram_used_by_luid
            .get(&adapter.luid_key)
            .copied()
            .unwrap_or(0);
        let temp_c = if query_temps {
            query_adapter_temp_c(adapter.luid_high, adapter.luid_low)
        } else {
            None
        };

        headline_util = headline_util.max(util_pct);
        total_used_bytes = total_used_bytes.saturating_add(used_bytes);
        total_limit_bytes = total_limit_bytes.saturating_add(adapter.vram_total_bytes);
        if let Some(t) = temp_c {
            hottest_temp = Some(hottest_temp.map_or(t, |cur| cur.max(t)));
        }

        out.push(GpuAdapterSample {
            index: adapter.index,
            luid: adapter.luid_key.clone(),
            name: adapter.name.clone(),
            is_discrete: adapter.is_discrete,
            util_pct,
            vram_used_mb: used_bytes / (1024 * 1024),
            vram_total_mb: adapter.vram_total_bytes / (1024 * 1024),
            temp_c,
        });
    }

    (
        out,
        headline_util,
        total_used_bytes,
        total_limit_bytes,
        hottest_temp,
    )
}

/// Aggregates per-PID GPU utilization (%) per hardware adapter (`max` across engines per PID).
pub fn aggregate_gpu_pid_utilization(
    adapters: &[HardwareAdapter],
    engine_items: &[(String, f64)],
) -> Vec<Vec<(u32, f32)>> {
    let mut per_pid_luid: HashMap<(String, u32), f32> = HashMap::new();
    for (name, val) in engine_items {
        if !val.is_finite() || *val <= 0.05 {
            continue;
        }
        if let Some((pid, luid, _phys, _eng)) = parse_gpu_engine_instance_with_pid(name) {
            if pid == 0 {
                continue;
            }
            let clamped = (*val).clamp(0.0, 100.0) as f32;
            per_pid_luid
                .entry((luid, pid))
                .and_modify(|cur| *cur = cur.max(clamped))
                .or_insert(clamped);
        }
    }

    adapters
        .iter()
        .map(|adapter| {
            let mut list: Vec<(u32, f32)> = per_pid_luid
                .iter()
                .filter_map(|((luid, pid), util)| (luid == &adapter.luid_key).then_some((*pid, *util)))
                .collect();
            list.sort_by(|a, b| b.1.total_cmp(&a.1));
            list
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pdh_gpu_engine_and_memory_instances() {
        let eng = "pid_10152_luid_0x00000000_0x0000dbf8_phys_0_eng_3_engtype_Compute 1";
        assert_eq!(
            parse_gpu_engine_instance(eng),
            Some(("0x00000000_0x0000DBF8".to_string(), 0, 3))
        );
        assert_eq!(
            parse_gpu_engine_instance_with_pid(eng),
            Some((10152, "0x00000000_0x0000DBF8".to_string(), 0, 3))
        );
        let mem = "luid_0x00000000_0x0000eaae_phys_0";
        assert_eq!(
            parse_gpu_memory_luid(mem),
            Some("0x00000000_0x0000EAAE".to_string())
        );
    }

    #[test]
    fn aggregates_utilization_by_luid_engine_and_vram() {
        let adapters = vec![
            HardwareAdapter {
                index: 0,
                luid_high: 0,
                luid_low: 0xDBF8,
                luid_key: "0x00000000_0x0000DBF8".to_string(),
                name: "Integrated GPU".to_string(),
                is_discrete: false,
                vram_total_bytes: 512 * 1024 * 1024,
            },
            HardwareAdapter {
                index: 1,
                luid_high: 0,
                luid_low: 0xEAAE,
                luid_key: "0x00000000_0x0000EAAE".to_string(),
                name: "Discrete GPU".to_string(),
                is_discrete: true,
                vram_total_bytes: 4096 * 1024 * 1024,
            },
        ];
        let engines = vec![
            (
                "pid_100_luid_0x00000000_0x0000DBF8_phys_0_eng_0_engtype_3D".to_string(),
                12.5,
            ),
            (
                "pid_200_luid_0x00000000_0x0000DBF8_phys_0_eng_0_engtype_3D".to_string(),
                7.5,
            ),
            (
                "pid_300_luid_0x00000000_0x0000DBF8_phys_0_eng_1_engtype_Copy".to_string(),
                4.0,
            ),
            (
                "pid_400_luid_0x00000000_0x0000EAAE_phys_0_eng_0_engtype_3D".to_string(),
                110.0,
            ),
        ];
        let mem = vec![
            ("luid_0x00000000_0x0000DBF8_phys_0".to_string(), (200 * 1024 * 1024) as f64),
            ("luid_0x00000000_0x0000EAAE_phys_0".to_string(), (1024 * 1024 * 1024) as f64),
        ];
        let (samples, headline, used, limit, _temp) =
            aggregate_gpu_samples(&adapters, &engines, &mem, false);
        assert_eq!(samples.len(), 2);
        assert!((samples[0].util_pct - 20.0).abs() < 0.01);
        assert_eq!(samples[0].vram_used_mb, 200);
        assert!((samples[1].util_pct - 100.0).abs() < 0.01);
        assert_eq!(samples[1].vram_used_mb, 1024);
        assert!((headline - 100.0).abs() < 0.01);
        assert_eq!(used, 1224 * 1024 * 1024);
        assert_eq!(limit, 4608 * 1024 * 1024);
    }

    #[test]
    fn enumerates_real_hardware_adapters_without_crashing() {
        let adapters = enumerate_hardware_adapters();
        // Headless CI VMs have zero physical GPUs (software/WARP adapters are filtered out).
        if adapters.is_empty() {
            let (samples, headline, used, limit, temp) =
                aggregate_gpu_samples(&adapters, &[], &[], false);
            assert!(samples.is_empty());
            assert_eq!(headline, 0.0);
            assert_eq!(used, 0);
            assert_eq!(limit, 0);
            assert_eq!(temp, None);
            assert!(aggregate_gpu_pid_utilization(&adapters, &[]).is_empty());
            return;
        }
        for (idx, a) in adapters.iter().enumerate() {
            assert_eq!(a.index, idx as u32);
            assert!(!a.name.is_empty());
            assert!(!a.luid_key.is_empty());
            let _temp = query_adapter_temp_c(a.luid_high, a.luid_low);
        }
    }
}

