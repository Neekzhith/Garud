//! Consumes physical `DiskIo` ETW events and maintains per-PID cumulative
//! read/write byte counters with a bounded `tid -> pid` cache.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::Arc;

use crate::service::{etw_restart_backoff_ms, sleep_interruptible, Shared};
use crate::winapi::disk_etw::{resolve_pid_for_thread, DiskTraceSession};

/// Cumulative physical disk bytes for one process since daemon start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DiskTotals {
    pub read_bytes: u64,
    pub write_bytes: u64,
}

/// Adds one physical disk transfer to the cumulative per-PID map.
pub fn accumulate(
    totals: &mut HashMap<u32, DiskTotals>,
    pid: u32,
    bytes: u64,
    is_write: bool,
) {
    let target_pid = if pid == u32::MAX { 4 } else { pid };
    let entry = totals.entry(target_pid).or_default();
    if is_write {
        entry.write_bytes = entry.write_bytes.saturating_add(bytes);
    } else {
        entry.read_bytes = entry.read_bytes.saturating_add(bytes);
    }
}

/// Starts the kernel `DiskIo` ETW session and automatically recovers with
/// bounded backoff if the session stops (for example after sleep/hibernate).
pub fn run(shared: Arc<Shared>) {
    let mut attempt: u32 = 0;
    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        let started = std::time::Instant::now();
        match DiskTraceSession::start() {
            Ok(session) => {
                let (sender, receiver) = std::sync::mpsc::channel();
                let consumer_shared = Arc::clone(&shared);
                let consumer = match std::thread::Builder::new()
                    .name("disk-etw-consumer".into())
                    .spawn(move || consume(consumer_shared, receiver))
                {
                    Ok(h) => h,
                    Err(err) => {
                        eprintln!("cannot start ETW disk consumer thread: {err}");
                        break;
                    }
                };
                shared.disk_etw_active.store(true, Ordering::Relaxed);
                println!("ETW disk listener active (DiskIo_TypeGroup1)");
                if let Err(err) = session.consume(sender) {
                    eprintln!("ETW disk listener stopped: {err}");
                }
                shared.disk_etw_active.store(false, Ordering::Relaxed);
                let _ = consumer.join();
                if started.elapsed() >= std::time::Duration::from_secs(30) {
                    attempt = 0;
                }
            }
            Err(err) => {
                if err.raw_os_error() == Some(5) {
                    eprintln!(
                        "ETW disk listener unavailable: {err} (falling back to GetProcessIoCounters)"
                    );
                    break;
                }
                eprintln!("ETW disk listener start failed: {err}");
            }
        }
        let delay = etw_restart_backoff_ms(attempt);
        attempt = attempt.saturating_add(1);
        if sleep_interruptible(&shared, delay) {
            break;
        }
    }
}

fn consume(shared: Arc<Shared>, receiver: Receiver<(Option<u32>, u32, u64, bool)>) {
    let mut tid_cache: HashMap<u32, u32> = HashMap::with_capacity(512);
    for (issuing_tid, header_pid, bytes, is_write) in receiver {
        let resolved_pid = match issuing_tid {
            Some(tid) => {
                if let Some(&cached) = tid_cache.get(&tid) {
                    cached
                } else {
                    let pid = resolve_pid_for_thread(tid).unwrap_or_else(|| {
                        if header_pid != 0 && header_pid != u32::MAX {
                            header_pid
                        } else {
                            4 // Attribute unresolvable async kernel I/O to System (PID 4)
                        }
                    });
                    if tid_cache.len() >= 4096 {
                        tid_cache.clear();
                    }
                    tid_cache.insert(tid, pid);
                    pid
                }
            }
            None => {
                if header_pid != 0 && header_pid != u32::MAX {
                    header_pid
                } else {
                    4
                }
            }
        };
        if let Ok(mut totals) = shared.disk_totals.lock() {
            accumulate(&mut totals, resolved_pid, bytes, is_write);
        }
        shared.disk_etw_events.fetch_add(1, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulate_tracks_read_write_and_maps_invalid_pid_to_system() {
        let mut map = HashMap::new();
        accumulate(&mut map, 42, 4096, false);
        accumulate(&mut map, 42, 8192, true);
        accumulate(&mut map, u32::MAX, 16384, false);
        assert_eq!(
            map.get(&42),
            Some(&DiskTotals {
                read_bytes: 4096,
                write_bytes: 8192
            })
        );
        assert_eq!(
            map.get(&4),
            Some(&DiskTotals {
                read_bytes: 16384,
                write_bytes: 0
            })
        );
    }
}
