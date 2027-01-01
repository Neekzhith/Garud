//! One-second sampler: turns raw cumulative counters into rates and frames.

use std::collections::HashMap;

use core_ipc::{
    CpuSample, DiskSample, GpuSample, NetworkSample, PeakTask, PeakTasks, ProcessSample,
    TelemetryFrame,
};

use crate::disk_listener::DiskTotals;
use crate::net_listener::NetTotals;
use crate::winapi::sampler::{
    sample_processes, sample_system_fast, CoreCpuRaw, ProcessRaw, SystemProbe,
};

/// Maximum real process tasks kept per subsystem in each `PeakTasks` snapshot
/// (an extra synthetic remainder slot may be appended when a gap exists).
pub const PEAK_TASKS_LIMIT: usize = 5;

pub const REM_DISK: &str = "System / Kernel I/O";
pub const REM_NET: &str = "Kernel / Link Overhead";
pub const REM_CPU: &str = "System / Interrupts / Short-lived";
pub const REM_GPU: &str = "Kernel / DWM / Short-lived";
pub const REM_MEM: &str = "Kernel / Drivers / Unmapped";

/// One sampler tick: the lane frame plus the per-process table.
#[derive(Debug, Clone)]
pub struct Sample {
    pub frame: TelemetryFrame,
    pub processes: Vec<ProcessSample>,
}

struct PrevSystem {
    time_ms: i64,
    idle_100ns: u64,
    kernel_100ns: u64,
    user_100ns: u64,
    per_core_cpu: Vec<CoreCpuRaw>,
    net_in_bytes: u64,
    net_out_bytes: u64,
}

#[derive(Clone, Copy)]
struct PrevProcess {
    cpu_100ns: u64,
    io_read_bytes: u64,
    io_write_bytes: u64,
    net_rx_bytes: u64,
    net_tx_bytes: u64,
}

/// Maximum elapsed wall-clock gap between two consecutive ticks before the
/// sampler treats it as a sleep/hibernate resume and resets baselines cleanly.
pub const MAX_VALID_SAMPLE_GAP_MS: i64 = 15_000;

/// Returns `Some(dt_sec)` for normal forward ticks (`1..=MAX_VALID_SAMPLE_GAP_MS`),
/// or `None` on backward clock jumps (NTP step) and long sleep/hibernate gaps.
pub fn classify_sample_dt(prev_ms: i64, now_ms: i64) -> Option<f64> {
    let delta_ms = now_ms.checked_sub(prev_ms)?;
    if delta_ms <= 0 || delta_ms > MAX_VALID_SAMPLE_GAP_MS {
        return None;
    }
    Some(delta_ms as f64 / 1000.0)
}

/// Stateful dual-speed sampler.
///
/// Crucially, `heavy_probe` / `prev_heavy` and `fast_probe` / `prev_fast` are
/// completely separate so sub-second `sample_fast()` calls NEVER advance the
/// 1 s `PDH` / CPU / Net baselines that `sample()` aligns with per-process rates.
pub struct Sampler {
    heavy_probe: SystemProbe,
    fast_probe: SystemProbe,
    prev_heavy: Option<PrevSystem>,
    prev_fast: Option<PrevSystem>,
    prev_processes: HashMap<u32, PrevProcess>,
    prev_disk_etw: HashMap<u32, DiskTotals>,
    last_proc_sample_ms: Option<i64>,
    num_cpus: f64,
    last_cpu_temp: Option<f32>,
    last_disk_temp: Option<f32>,
    last_adapter_temps: Vec<Option<f32>>,
    last_peaks: PeakTasks,
    last_heavy_frame: Option<TelemetryFrame>,
    last_process_count: u32,
}

impl Sampler {
    pub fn new() -> Self {
        let num_cpus = std::thread::available_parallelism()
            .map(|count| count.get() as f64)
            .unwrap_or(1.0);
        Self {
            heavy_probe: SystemProbe::new(),
            fast_probe: SystemProbe::new(),
            prev_heavy: None,
            prev_fast: None,
            prev_processes: HashMap::new(),
            prev_disk_etw: HashMap::new(),
            last_proc_sample_ms: None,
            num_cpus,
            last_cpu_temp: None,
            last_disk_temp: None,
            last_adapter_temps: Vec::new(),
            last_peaks: PeakTasks::default(),
            last_heavy_frame: None,
            last_process_count: 0,
        }
    }

    /// Lightweight aggregate-only tick using its own `fast_probe` / `prev_fast`
    /// so it never shifts the 1 s heavy tick's `PDH` or cumulative counters.
    /// Reuses `last_peaks` per subsystem ONLY when the fast aggregate stays close
    /// to the last heavy tick; otherwise drops stale task rows rather than showing
    /// a previous second's spike on a quiet tick (or vice versa).
    pub fn sample_fast(&mut self, now_ms: i64) -> TelemetryFrame {
        let (mut frame, _) = self.collect_aggregate(false, now_ms, false, false);
        frame.peaks = match &self.last_heavy_frame {
            Some(heavy) => build_fast_peaks(&self.last_peaks, heavy, &frame),
            None => PeakTasks::default(),
        };
        frame.process_count = self.last_process_count;
        frame
    }

    /// Full heavy tick where `snapshot_etw` runs *immediately after* `collect_aggregate()`
    /// so `ControlTraceW(FLUSH)` drains kernel ETW buffers covering the exact same
    /// window as `PDH` Disk and `GetIfTable2` Network totals.
    pub fn sample_with_flush(
        &mut self,
        now_ms: i64,
        snapshot_etw: impl FnOnce() -> (HashMap<u32, NetTotals>, bool, HashMap<u32, DiskTotals>, bool),
    ) -> Sample {
        let (mut frame, gpu_pid_util) = self.collect_aggregate(true, now_ms, true, true);
        let (net_totals, net_active, disk_totals, disk_active) = snapshot_etw();
        let gpu_by_pid = gpu_percent_by_pid(&gpu_pid_util);
        let (proc_dt_sec, proc_gap_reset) = match self.last_proc_sample_ms {
            Some(prev_ms) => match classify_sample_dt(prev_ms, now_ms) {
                Some(dt) => (dt, false),
                None => (1.0, true),
            },
            None => (1.0, false),
        };
        if proc_gap_reset {
            // Backward clock jump or sleep/hibernate gap: clear stale baselines so
            // delta rates never explode into bogus spikes on the resume tick.
            self.prev_processes.clear();
            self.prev_disk_etw.clear();
        }
        let (mut processes, proc_starts, etw_short_disk_bps) = self.sample_processes(
            proc_dt_sec,
            &net_totals,
            net_active,
            &disk_totals,
            disk_active,
            &gpu_by_pid,
        );
        compute_est_power_shares(&mut processes, frame.battery.power_draw_mw);
        self.last_proc_sample_ms = Some(now_ms);
        self.last_process_count = processes.len() as u32;
        frame.process_count = self.last_process_count;

        let mut peaks = build_peak_tasks(&processes, &proc_starts, &gpu_pid_util);
        let sum_cpu: f64 = processes.iter().map(|s| f64::from(s.cpu_percent)).sum();
        let sum_mem: f64 = processes.iter().map(|s| s.ram_bytes as f64).sum();
        let sum_disk: f64 = processes
            .iter()
            .map(|s| (s.disk_read_bytes_per_sec.saturating_add(s.disk_write_bytes_per_sec)) as f64)
            .sum::<f64>()
            + etw_short_disk_bps;
        let sum_net: f64 = processes
            .iter()
            .map(|s| {
                (s.net_down_bytes_per_sec
                    .unwrap_or(0)
                    .saturating_add(s.net_up_bytes_per_sec.unwrap_or(0))) as f64
            })
            .sum();
        let sum_gpu: f64 = gpu_pid_util
            .iter()
            .map(|list| list.iter().map(|&(_, u)| f64::from(u)).sum::<f64>())
            .fold(0.0_f64, f64::max);
        if etw_short_disk_bps > 16_384.0 {
            peaks.disk.push(PeakTask {
                pid: 0,
                start_time_ms: 0,
                name: "Short-lived processes".to_string(),
                value: etw_short_disk_bps,
            });
        }
        reconcile_peak_remainders(
            &mut peaks,
            &frame,
            sum_cpu,
            sum_mem,
            sum_disk,
            sum_net,
            sum_gpu,
        );
        self.last_peaks = peaks.clone();
        self.last_heavy_frame = Some(frame.clone());
        frame.peaks = peaks;

        Sample { frame, processes }
    }

    fn collect_aggregate(
        &mut self,
        is_heavy: bool,
        now_ms: i64,
        query_temps: bool,
        include_gpu_pids: bool,
    ) -> (TelemetryFrame, Vec<Vec<(u32, f32)>>) {
        let probe = if is_heavy {
            &self.heavy_probe
        } else {
            &self.fast_probe
        };
        let mut raw = sample_system_fast(probe, query_temps, include_gpu_pids);

        if query_temps {
            self.last_cpu_temp = raw.package_temp_c;
            self.last_disk_temp = raw.disk_temp_c;
            self.last_adapter_temps = raw.gpu_adapters.iter().map(|a| a.temp_c).collect();
        } else {
            raw.package_temp_c = self.last_cpu_temp;
            raw.disk_temp_c = self.last_disk_temp;
            for (idx, adapter) in raw.gpu_adapters.iter_mut().enumerate() {
                if let Some(&cached) = self.last_adapter_temps.get(idx) {
                    adapter.temp_c = cached;
                }
            }
            raw.gpu_temp_c = raw
                .gpu_adapters
                .iter()
                .filter_map(|a| a.temp_c)
                .reduce(f32::max);
        }

        let prev_slot = if is_heavy {
            &mut self.prev_heavy
        } else {
            &mut self.prev_fast
        };
        let valid_dt = prev_slot
            .as_ref()
            .and_then(|prev| classify_sample_dt(prev.time_ms, now_ms));

        let (cpu_percent, per_core_percent, net_down, net_up) = match (prev_slot.as_ref(), valid_dt) {
            (Some(prev), Some(dt_sec)) => {
                let total_delta = raw
                    .kernel_100ns
                    .saturating_sub(prev.kernel_100ns)
                    .saturating_add(raw.user_100ns.saturating_sub(prev.user_100ns));
                let idle_delta = raw.idle_100ns.saturating_sub(prev.idle_100ns);
                let cpu = if total_delta > 0 {
                    let busy = total_delta.saturating_sub(idle_delta) as f64;
                    (busy / total_delta as f64 * 100.0).clamp(0.0, 100.0) as f32
                } else {
                    0.0
                };
                let cores = compute_per_core_percents(&prev.per_core_cpu, &raw.per_core_cpu);
                let down =
                    (raw.net_in_bytes.saturating_sub(prev.net_in_bytes) as f64 / dt_sec) as u64;
                let up =
                    (raw.net_out_bytes.saturating_sub(prev.net_out_bytes) as f64 / dt_sec) as u64;
                (cpu, cores, down, up)
            }
            _ => (0.0, vec![0.0; raw.per_core_cpu.len()], 0, 0),
        };

        let gpu_pids = raw.gpu_pid_util;
        let frame = TelemetryFrame {
            timestamp_ms: now_ms,
            cpu: CpuSample {
                usage_percent: cpu_percent,
                package_temp_c: raw.package_temp_c,
                per_core_percent,
            },
            memory: raw.memory,
            gpu: GpuSample {
                usage_percent: raw.gpu_percent.unwrap_or(0.0),
                vram_used_bytes: raw.vram_used_bytes.unwrap_or(0),
                vram_total_bytes: raw.vram_total_bytes.unwrap_or(0),
                temp_c: raw.gpu_temp_c,
                adapters: raw.gpu_adapters,
            },
            disk: DiskSample {
                read_bytes_per_sec: raw.disk_read_bytes_per_sec,
                write_bytes_per_sec: raw.disk_write_bytes_per_sec,
                temp_c: raw.disk_temp_c,
            },
            network: NetworkSample {
                down_bytes_per_sec: net_down,
                up_bytes_per_sec: net_up,
            },
            battery: raw.battery,
            process_count: 0,
            events: Vec::new(),
            peaks: PeakTasks::default(),
            enforcement_enabled: false,
            passive_bypass: false,
            monitoring_paused: false,
        };

        *prev_slot = Some(PrevSystem {
            time_ms: now_ms,
            idle_100ns: raw.idle_100ns,
            kernel_100ns: raw.kernel_100ns,
            user_100ns: raw.user_100ns,
            per_core_cpu: raw.per_core_cpu,
            net_in_bytes: raw.net_in_bytes,
            net_out_bytes: raw.net_out_bytes,
        });

        (frame, gpu_pids)
    }

    fn sample_processes(
        &mut self,
        dt_sec: f64,
        net_totals: &HashMap<u32, NetTotals>,
        net_active: bool,
        disk_totals: &HashMap<u32, DiskTotals>,
        disk_active: bool,
        gpu_by_pid: &HashMap<u32, f32>,
    ) -> (Vec<ProcessSample>, HashMap<u32, (String, i64)>, f64) {
        let raw_processes = sample_processes();
        let mut next = HashMap::with_capacity(raw_processes.len());
        let mut samples = Vec::with_capacity(raw_processes.len());
        let mut proc_info = HashMap::with_capacity(raw_processes.len());
        let mut alive_pids = std::collections::HashSet::with_capacity(raw_processes.len());

        for raw in raw_processes {
            alive_pids.insert(raw.pid);
            let prev = self.prev_processes.get(&raw.pid);
            let cpu_delta = prev.map_or(0, |p| raw.cpu_time_100ns.saturating_sub(p.cpu_100ns));
            let (read_delta, write_delta) = if disk_active {
                let cur = disk_totals.get(&raw.pid).copied().unwrap_or_default();
                let pd = self.prev_disk_etw.get(&raw.pid).copied().unwrap_or_default();
                (
                    cur.read_bytes.saturating_sub(pd.read_bytes),
                    cur.write_bytes.saturating_sub(pd.write_bytes),
                )
            } else {
                (
                    prev.map_or(0, |p| raw.io_read_bytes.saturating_sub(p.io_read_bytes)),
                    prev.map_or(0, |p| raw.io_write_bytes.saturating_sub(p.io_write_bytes)),
                )
            };
            let totals = net_totals.get(&raw.pid).copied().unwrap_or_default();
            let net_down = if net_active {
                let delta = prev.map_or(0, |p| totals.rx_bytes.saturating_sub(p.net_rx_bytes));
                Some((delta as f64 / dt_sec) as u64)
            } else {
                None
            };
            let net_up = if net_active {
                let delta = prev.map_or(0, |p| totals.tx_bytes.saturating_sub(p.net_tx_bytes));
                Some((delta as f64 / dt_sec) as u64)
            } else {
                None
            };

            // 100 ns CPU ticks over (wall seconds * cores) as a percentage of the machine.
            let cpu_percent = (cpu_delta as f64 / (dt_sec * 10_000_000.0 * self.num_cpus) * 100.0)
                .clamp(0.0, 100.0) as f32;

            next.insert(
                raw.pid,
                PrevProcess {
                    cpu_100ns: raw.cpu_time_100ns,
                    io_read_bytes: raw.io_read_bytes,
                    io_write_bytes: raw.io_write_bytes,
                    net_rx_bytes: totals.rx_bytes,
                    net_tx_bytes: totals.tx_bytes,
                },
            );
            proc_info.insert(raw.pid, (raw.name.clone(), raw.creation_time_ms));

            samples.push(process_sample(
                &raw,
                cpu_percent,
                gpu_by_pid.get(&raw.pid).copied().unwrap_or(0.0),
                dt_sec,
                read_delta,
                write_delta,
                net_down,
                net_up,
            ));
        }

        // Capture physical DiskIo generated by processes that exited between ticks.
        let mut short_lived_disk_bps = 0.0_f64;
        if disk_active {
            for (&pid, &cur) in disk_totals {
                if alive_pids.contains(&pid) {
                    continue;
                }
                let pd = self.prev_disk_etw.get(&pid).copied().unwrap_or_default();
                let delta = cur
                    .read_bytes
                    .saturating_sub(pd.read_bytes)
                    .saturating_add(cur.write_bytes.saturating_sub(pd.write_bytes));
                if delta > 0 {
                    short_lived_disk_bps += delta as f64 / dt_sec;
                }
            }
            self.prev_disk_etw = disk_totals.clone();
        }

        self.prev_processes = next;
        (samples, proc_info, short_lived_disk_bps)
    }
}

/// Copies `last_peaks` per subsystem onto a sub-second `sample_fast` frame
/// ONLY when that subsystem's aggregate total stayed close to the last aligned
/// 1 s heavy tick. Prevents a previous second's `171.8 MB/s` spike from ever
/// appearing under a quiet `3.3 MB/s` fast tick (or vice versa).
fn build_fast_peaks(
    last_peaks: &PeakTasks,
    heavy: &TelemetryFrame,
    fast: &TelemetryFrame,
) -> PeakTasks {
    let close = |a: f64, b: f64, abs_tol: f64| -> bool {
        let diff = (a - b).abs();
        diff <= abs_tol.max(a.max(b) * 0.25)
    };

    let h_disk = heavy.disk.read_bytes_per_sec.saturating_add(heavy.disk.write_bytes_per_sec) as f64;
    let f_disk = fast.disk.read_bytes_per_sec.saturating_add(fast.disk.write_bytes_per_sec) as f64;
    let h_net = heavy.network.down_bytes_per_sec.saturating_add(heavy.network.up_bytes_per_sec) as f64;
    let f_net = fast.network.down_bytes_per_sec.saturating_add(fast.network.up_bytes_per_sec) as f64;

    let mut out = PeakTasks {
        cpu: if close(f64::from(heavy.cpu.usage_percent), f64::from(fast.cpu.usage_percent), 8.0) {
            last_peaks.cpu.clone()
        } else {
            Vec::new()
        },
        memory: if close(heavy.memory.ram_used_bytes as f64, fast.memory.ram_used_bytes as f64, 256.0 * 1024.0 * 1024.0) {
            last_peaks.memory.clone()
        } else {
            Vec::new()
        },
        disk: if close(h_disk, f_disk, 2_000_000.0) {
            last_peaks.disk.clone()
        } else {
            Vec::new()
        },
        net: if close(h_net, f_net, 100_000.0) {
            last_peaks.net.clone()
        } else {
            Vec::new()
        },
        gpu: if close(f64::from(heavy.gpu.usage_percent), f64::from(fast.gpu.usage_percent), 8.0) {
            last_peaks.gpu.clone()
        } else {
            Vec::new()
        },
        gpu_adapters: heavy
            .gpu
            .adapters
            .iter()
            .enumerate()
            .map(|(idx, ha)| {
                let fa = fast.gpu.adapters.get(idx).map(|a| a.util_pct).unwrap_or(0.0);
                if close(f64::from(ha.util_pct), f64::from(fa), 8.0) {
                    last_peaks.gpu_adapters.get(idx).cloned().unwrap_or_default()
                } else {
                    Vec::new()
                }
            })
            .collect(),
    };
    reconcile_peak_remainders(&mut out, fast, 0.0, 0.0, 0.0, 0.0, 0.0);
    out
}

/// Checks whether a `PeakTask` is a synthetic remainder row emitted for honesty.
pub fn is_remainder_name(name: &str) -> bool {
    matches!(
        name,
        REM_DISK | REM_NET | REM_CPU | REM_GPU | REM_MEM | "Short-lived processes"
    )
}

/// Strips prior remainder rows and appends fresh remainder rows so each graph's
/// popup totals visibly reconcile against the exact plotted aggregate total.
fn reconcile_peak_remainders(
    peaks: &mut PeakTasks,
    frame: &TelemetryFrame,
    mut sum_cpu: f64,
    mut sum_mem: f64,
    mut sum_disk: f64,
    mut sum_net: f64,
    mut sum_gpu: f64,
) {
    peaks.cpu.retain(|t| !is_remainder_name(&t.name));
    peaks.memory.retain(|t| !is_remainder_name(&t.name));
    peaks.disk.retain(|t| !is_remainder_name(&t.name));
    peaks.net.retain(|t| !is_remainder_name(&t.name));
    peaks.gpu.retain(|t| !is_remainder_name(&t.name));
    for list in &mut peaks.gpu_adapters {
        list.retain(|t| !is_remainder_name(&t.name));
    }

    // When called from `sample_fast`, caller passes 0 sums -> derive from existing entries.
    if sum_cpu == 0.0 {
        sum_cpu = peaks.cpu.iter().map(|t| t.value).sum();
    }
    if sum_mem == 0.0 {
        sum_mem = peaks.memory.iter().map(|t| t.value).sum();
    }
    if sum_disk == 0.0 {
        sum_disk = peaks.disk.iter().map(|t| t.value).sum();
    }
    if sum_net == 0.0 {
        sum_net = peaks.net.iter().map(|t| t.value).sum();
    }
    if sum_gpu == 0.0 {
        sum_gpu = peaks.gpu.iter().map(|t| t.value).sum();
    }

    let push_rem = |list: &mut Vec<PeakTask>, name: &str, gap: f64| {
        list.push(PeakTask {
            pid: 0,
            start_time_ms: 0,
            name: name.to_string(),
            value: gap,
        });
    };

    let cpu_gap = f64::from(frame.cpu.usage_percent) - sum_cpu;
    if cpu_gap > 1.5 {
        push_rem(&mut peaks.cpu, REM_CPU, cpu_gap);
    }

    let mem_gap = frame.memory.ram_used_bytes as f64 - sum_mem;
    if mem_gap > 32.0 * 1024.0 * 1024.0 {
        push_rem(&mut peaks.memory, REM_MEM, mem_gap);
    }

    let disk_total =
        frame.disk.read_bytes_per_sec.saturating_add(frame.disk.write_bytes_per_sec) as f64;
    let disk_gap = disk_total - sum_disk;
    if disk_gap > 16_384.0 && disk_gap > disk_total * 0.05 {
        push_rem(&mut peaks.disk, REM_DISK, disk_gap);
    }

    let net_total =
        frame.network.down_bytes_per_sec.saturating_add(frame.network.up_bytes_per_sec) as f64;
    let net_gap = net_total - sum_net;
    if net_gap > 4_096.0 && net_gap > net_total * 0.05 {
        push_rem(&mut peaks.net, REM_NET, net_gap);
    }

    let gpu_gap = f64::from(frame.gpu.usage_percent) - sum_gpu;
    if gpu_gap > 2.0 {
        push_rem(&mut peaks.gpu, REM_GPU, gpu_gap);
    }
    for (idx, adapter) in frame.gpu.adapters.iter().enumerate() {
        if let Some(list) = peaks.gpu_adapters.get_mut(idx) {
            let asum: f64 = list.iter().map(|t| t.value).sum();
            let agap = f64::from(adapter.util_pct) - asum;
            if agap > 2.0 {
                push_rem(list, REM_GPU, agap);
            }
        }
    }
}

/// Extracts top 5 tasks per subsystem (and top 3 per GPU adapter) for history/hover tooltips.
pub fn build_peak_tasks(
    samples: &[ProcessSample],
    proc_info: &HashMap<u32, (String, i64)>,
    gpu_pid_util: &[Vec<(u32, f32)>],
) -> PeakTasks {
    let start_of = |pid: u32| -> i64 { proc_info.get(&pid).map(|v| v.1).unwrap_or(0) };

    let top_by = |score: &dyn Fn(&ProcessSample) -> f64, min_val: f64| -> Vec<PeakTask> {
        let mut items: Vec<PeakTask> = samples
            .iter()
            .filter(|s| s.pid != 0)
            .filter_map(|s| {
                let v = score(s);
                (v > min_val).then(|| PeakTask {
                    pid: s.pid,
                    start_time_ms: start_of(s.pid),
                    name: s.name.clone(),
                    value: v,
                })
            })
            .collect();
        items.sort_by(|a, b| b.value.total_cmp(&a.value));
        items.truncate(PEAK_TASKS_LIMIT);
        items
    };

    let cpu = top_by(&|s| f64::from(s.cpu_percent), 0.05);
    let memory = top_by(&|s| s.ram_bytes as f64, 0.0);
    let disk = top_by(
        &|s| (s.disk_read_bytes_per_sec + s.disk_write_bytes_per_sec) as f64,
        1024.0,
    );
    let net = top_by(
        &|s| {
            (s.net_down_bytes_per_sec.unwrap_or(0) + s.net_up_bytes_per_sec.unwrap_or(0)) as f64
        },
        128.0,
    );

    let mut gpu_max_by_pid: HashMap<u32, f32> = HashMap::new();
    let gpu_adapters: Vec<Vec<PeakTask>> = gpu_pid_util
        .iter()
        .map(|adapter_list| {
            adapter_list
                .iter()
                .take(3)
                .filter_map(|&(pid, util)| {
                    gpu_max_by_pid
                        .entry(pid)
                        .and_modify(|cur| *cur = cur.max(util))
                        .or_insert(util);
                    let (name, start_ms) = proc_info.get(&pid)?;
                    Some(PeakTask {
                        pid,
                        start_time_ms: *start_ms,
                        name: name.clone(),
                        value: f64::from(util),
                    })
                })
                .collect()
        })
        .collect();

    let mut gpu: Vec<PeakTask> = gpu_max_by_pid
        .into_iter()
        .filter_map(|(pid, util)| {
            let (name, start_ms) = proc_info.get(&pid)?;
            Some(PeakTask {
                pid,
                start_time_ms: *start_ms,
                name: name.clone(),
                value: f64::from(util),
            })
        })
        .collect();
    gpu.sort_by(|a, b| b.value.total_cmp(&a.value));
    gpu.truncate(PEAK_TASKS_LIMIT);

    PeakTasks {
        cpu,
        memory,
        disk,
        net,
        gpu,
        gpu_adapters,
    }
}

fn process_sample(
    raw: &ProcessRaw,
    cpu_percent: f32,
    gpu_percent: f32,
    dt_sec: f64,
    read_delta: u64,
    write_delta: u64,
    net_down: Option<u64>,
    net_up: Option<u64>,
) -> ProcessSample {
    ProcessSample {
        pid: raw.pid,
        parent_pid: raw.parent_pid,
        name: raw.name.clone(),
        cpu_percent,
        ram_bytes: raw.ram_bytes,
        disk_read_bytes_per_sec: (read_delta as f64 / dt_sec) as u64,
        disk_write_bytes_per_sec: (write_delta as f64 / dt_sec) as u64,
        net_down_bytes_per_sec: net_down,
        net_up_bytes_per_sec: net_up,
        private_bytes: raw.private_bytes,
        is_suspended: raw.is_suspended,
        gpu_percent,
        est_power_mw: None,
    }
}

/// Distributes system battery/power draw across active processes using a
/// weighted activity heuristic (CPU, GPU, Disk I/O, Network).
pub(crate) fn compute_est_power_shares(samples: &mut [ProcessSample], total_mw: Option<f32>) {
    let Some(total) = total_mw.filter(|w| w.is_finite() && *w > 0.0) else {
        for s in samples {
            s.est_power_mw = None;
        }
        return;
    };
    let weights: Vec<f64> = samples
        .iter()
        .map(|s| {
            let cpu = f64::from(s.cpu_percent.max(0.0));
            let gpu = f64::from(s.gpu_percent.max(0.0)) * 0.6;
            let disk_mb_s = (s.disk_read_bytes_per_sec.saturating_add(s.disk_write_bytes_per_sec))
                as f64
                / 1_000_000.0;
            let net_mbps = match (s.net_down_bytes_per_sec, s.net_up_bytes_per_sec) {
                (Some(d), Some(u)) => d.saturating_add(u) as f64 * 8.0 / 1_000_000.0,
                _ => 0.0,
            };
            cpu + gpu + disk_mb_s * 0.25 + net_mbps * 0.08
        })
        .collect();
    let sum: f64 = weights.iter().sum();
    if sum <= 1e-6 {
        for s in samples {
            s.est_power_mw = Some(0.0);
        }
        return;
    }
    for (s, w) in samples.iter_mut().zip(weights.iter()) {
        s.est_power_mw = Some(((w / sum) * f64::from(total)) as f32);
    }
}

pub(crate) fn gpu_percent_by_pid(gpu_pid_util: &[Vec<(u32, f32)>]) -> HashMap<u32, f32> {
    let mut map: HashMap<u32, f32> = HashMap::new();
    for adapter in gpu_pid_util {
        for &(pid, util) in adapter {
            if !util.is_finite() || util <= 0.0 {
                continue;
            }
            let clamped = util.clamp(0.0, 100.0);
            map.entry(pid)
                .and_modify(|cur| *cur = cur.max(clamped))
                .or_insert(clamped);
        }
    }
    map
}

pub(crate) fn compute_per_core_percents(prev: &[CoreCpuRaw], curr: &[CoreCpuRaw]) -> Vec<f32> {
    if prev.len() != curr.len() {
        return vec![0.0; curr.len()];
    }
    prev.iter()
        .zip(curr.iter())
        .map(|(p, c)| {
            let total = c
                .kernel_100ns
                .saturating_sub(p.kernel_100ns)
                .saturating_add(c.user_100ns.saturating_sub(p.user_100ns));
            let idle = c.idle_100ns.saturating_sub(p.idle_100ns);
            if total > 0 {
                let busy = total.saturating_sub(idle) as f64;
                (busy / total as f64 * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_sample_dt_guards_backward_and_sleep_gaps() {
        assert_eq!(classify_sample_dt(1_000, 2_000), Some(1.0));
        assert_eq!(classify_sample_dt(1_000, 1_500), Some(0.5));
        assert_eq!(classify_sample_dt(1_000, 16_000), Some(15.0));
        // Backward clock jump / identical timestamp -> reset baseline.
        assert_eq!(classify_sample_dt(2_000, 2_000), None);
        assert_eq!(classify_sample_dt(2_000, 1_999), None);
        // Sleep/hibernate gap (> 15 s) -> reset baseline.
        assert_eq!(classify_sample_dt(1_000, 16_001), None);
        assert_eq!(classify_sample_dt(1_000, 3_600_000), None);
    }

    #[test]
    fn compute_per_core_percents_handles_deltas_mismatches_and_zero() {
        let prev = vec![
            CoreCpuRaw {
                idle_100ns: 100,
                kernel_100ns: 200,
                user_100ns: 50,
            },
            CoreCpuRaw {
                idle_100ns: 500,
                kernel_100ns: 500,
                user_100ns: 0,
            },
        ];
        let curr = vec![
            CoreCpuRaw {
                idle_100ns: 150,   // +50 idle
                kernel_100ns: 275, // +75 kernel (includes idle)
                user_100ns: 75,    // +25 user -> total=100, busy=50 -> 50%
            },
            CoreCpuRaw {
                idle_100ns: 500,
                kernel_100ns: 500,
                user_100ns: 0, // total=0 -> 0%
            },
        ];
        let pcts = compute_per_core_percents(&prev, &curr);
        assert_eq!(pcts.len(), 2);
        assert!((pcts[0] - 50.0).abs() < 1e-4);
        assert!((pcts[1] - 0.0).abs() < 1e-4);

        // Length mismatch safely resets to zeros matching `curr.len()`.
        assert_eq!(compute_per_core_percents(&prev[..1], &curr), vec![0.0, 0.0]);
    }

    #[test]
    fn gpu_percent_by_pid_takes_max_across_adapters() {
        let gpu_pid_util = vec![
            vec![(10, 12.5), (20, 4.0)],
            vec![(10, 38.0), (30, 150.0)],
        ];
        let map = gpu_percent_by_pid(&gpu_pid_util);
        assert!((map[&10] - 38.0).abs() < 1e-4);
        assert!((map[&20] - 4.0).abs() < 1e-4);
        assert!((map[&30] - 100.0).abs() < 1e-4);
    }

    #[test]
    fn compute_est_power_shares_sums_to_total_and_handles_none() {
        let mut samples = vec![
            ProcessSample {
                pid: 1,
                parent_pid: 0,
                name: "a.exe".to_string(),
                cpu_percent: 30.0,
                ram_bytes: 0,
                disk_read_bytes_per_sec: 0,
                disk_write_bytes_per_sec: 0,
                net_down_bytes_per_sec: None,
                net_up_bytes_per_sec: None,
                private_bytes: None,
                is_suspended: false,
                gpu_percent: 0.0,
                est_power_mw: None,
            },
            ProcessSample {
                pid: 2,
                parent_pid: 0,
                name: "b.exe".to_string(),
                cpu_percent: 10.0,
                ram_bytes: 0,
                disk_read_bytes_per_sec: 0,
                disk_write_bytes_per_sec: 0,
                net_down_bytes_per_sec: None,
                net_up_bytes_per_sec: None,
                private_bytes: None,
                is_suspended: false,
                gpu_percent: 0.0,
                est_power_mw: None,
            },
        ];
        compute_est_power_shares(&mut samples, None);
        assert_eq!(samples[0].est_power_mw, None);

        compute_est_power_shares(&mut samples, Some(10_000.0));
        let p0 = samples[0].est_power_mw.expect("p0");
        let p1 = samples[1].est_power_mw.expect("p1");
        assert!((p0 - 7_500.0).abs() < 1.0);
        assert!((p1 - 2_500.0).abs() < 1.0);
    }

    #[test]
    fn reconcile_peak_remainders_accounts_for_all_subsystem_gaps() {
        let mut peaks = PeakTasks {
            cpu: vec![PeakTask { pid: 10, start_time_ms: 1, name: "app.exe".into(), value: 10.0 }],
            memory: vec![PeakTask { pid: 10, start_time_ms: 1, name: "app.exe".into(), value: 500_000_000.0 }],
            disk: vec![PeakTask { pid: 10, start_time_ms: 1, name: "app.exe".into(), value: 1_200_000.0 }],
            net: vec![PeakTask { pid: 10, start_time_ms: 1, name: "app.exe".into(), value: 10_000.0 }],
            gpu: vec![PeakTask { pid: 10, start_time_ms: 1, name: "app.exe".into(), value: 5.0 }],
            gpu_adapters: vec![vec![PeakTask { pid: 10, start_time_ms: 1, name: "app.exe".into(), value: 5.0 }]],
        };
        let mut frame = TelemetryFrame::default();
        frame.cpu.usage_percent = 25.0;
        frame.memory.ram_used_bytes = 2_000_000_000;
        frame.disk.read_bytes_per_sec = 251_700_000;
        frame.disk.write_bytes_per_sec = 2_300_000;
        frame.network.down_bytes_per_sec = 200_000;
        frame.gpu.usage_percent = 20.0;
        frame.gpu.adapters.push(core_ipc::GpuAdapterSample {
            index: 0,
            util_pct: 20.0,
            ..Default::default()
        });

        reconcile_peak_remainders(
            &mut peaks,
            &frame,
            10.0,
            500_000_000.0,
            1_200_000.0,
            10_000.0,
            5.0,
        );

        let disk_rem = peaks.disk.iter().find(|t| t.name == REM_DISK).expect("disk remainder");
        assert!((disk_rem.value - 252_800_000.0).abs() < 1.0);
        assert!(peaks.net.iter().any(|t| t.name == REM_NET));
        assert!(peaks.cpu.iter().any(|t| t.name == REM_CPU));
        assert!(peaks.gpu.iter().any(|t| t.name == REM_GPU));
        assert!(peaks.memory.iter().any(|t| t.name == REM_MEM));
    }

    #[test]
    fn fast_peaks_drop_stale_disk_spike_on_quiet_tick() {
        let mut heavy = TelemetryFrame::default();
        heavy.disk.write_bytes_per_sec = 234_300_000;
        let last_peaks = PeakTasks {
            disk: vec![PeakTask {
                pid: 42,
                start_time_ms: 1,
                name: "PowerToys.exe".into(),
                value: 157_800_000.0,
            }],
            ..Default::default()
        };
        let mut fast = TelemetryFrame::default();
        fast.disk.read_bytes_per_sec = 400_000;
        fast.disk.write_bytes_per_sec = 2_900_000; // 3.3 MB/s quiet tick

        let out = build_fast_peaks(&last_peaks, &heavy, &fast);
        // Must NEVER attach stale 157.8 MB/s PowerToys.exe onto a 3.3 MB/s tick.
        assert!(!out.disk.iter().any(|t| t.name == "PowerToys.exe"));
        let sum: f64 = out.disk.iter().map(|t| t.value).sum();
        assert!((sum - 3_300_000.0).abs() < 1.0);
    }
}
