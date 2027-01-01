//! Consumes DNS and network byte events from the ETW listener.
//!
//! DNS answers fill the shared domain cache. Byte events add to per-PID
//! cumulative counters that the 1 Hz sampler turns into rates. Without
//! administrator rights the session does not start, `net_etw_active` stays
//! false, and the sampler reports `None` for the network rate fields.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::service::{etw_restart_backoff_ms, sleep_interruptible, Shared};
use crate::winapi::net_etw::{NetEtwEvent, NetTraceSession};

/// Cumulative bytes for one process since the listener started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetTotals {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

/// Adds one byte event to the cumulative map. Pure, so tests cover it.
pub fn accumulate(
    totals: &mut HashMap<u32, NetTotals>,
    pid: u32,
    bytes: u64,
    outbound: bool,
) {
    if pid == 0 {
        return;
    }
    let entry = totals.entry(pid).or_default();
    if outbound {
        entry.tx_bytes = entry.tx_bytes.saturating_add(bytes);
    } else {
        entry.rx_bytes = entry.rx_bytes.saturating_add(bytes);
    }
}

/// Starts the ETW network session and automatically recovers with bounded
/// backoff if the session stops (for example after sleep/hibernate).
///
/// Without administrator rights (`ERROR_ACCESS_DENIED`), logs once and exits
/// cleanly so the daemon keeps running without per-process network rates.
pub fn run(shared: Arc<Shared>) {
    let mut attempt: u32 = 0;
    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        let started = std::time::Instant::now();
        match NetTraceSession::start() {
            Ok(session) => {
                let (sender, receiver) = std::sync::mpsc::channel();
                let consumer_shared = Arc::clone(&shared);
                let consumer = match std::thread::Builder::new()
                    .name("net-etw-consumer".into())
                    .spawn(move || consume(consumer_shared, receiver))
                {
                    Ok(h) => h,
                    Err(err) => {
                        eprintln!("cannot start ETW network consumer thread: {err}");
                        break;
                    }
                };
                shared.net_etw_active.store(true, Ordering::Relaxed);
                println!(
                    "ETW network listener active (Microsoft-Windows-DNS-Client, Microsoft-Windows-Kernel-Network)"
                );
                if let Err(err) = session.consume(sender) {
                    eprintln!("ETW network listener stopped: {err}");
                }
                shared.net_etw_active.store(false, Ordering::Relaxed);
                let _ = consumer.join();
                if started.elapsed() >= std::time::Duration::from_secs(30) {
                    attempt = 0;
                }
            }
            Err(err) => {
                if err.raw_os_error() == Some(5) {
                    eprintln!(
                        "ETW network listener unavailable: {err} (administrator rights are required)"
                    );
                    break;
                }
                eprintln!("ETW network listener start failed: {err}");
            }
        }
        let delay = etw_restart_backoff_ms(attempt);
        attempt = attempt.saturating_add(1);
        if sleep_interruptible(&shared, delay) {
            break;
        }
    }
}

fn consume(shared: Arc<Shared>, receiver: Receiver<NetEtwEvent>) {
    for event in receiver {
        match event {
            NetEtwEvent::Dns {
                query_name,
                addresses,
            } => {
                let now = unix_ms();
                match shared.dns_cache.lock() {
                    Ok(mut cache) => {
                        cache.insert_result(&query_name, &addresses, now);
                        cache.prune(now);
                    }
                    Err(_) => eprintln!("DNS cache is unavailable after a panic"),
                }
            }
            NetEtwEvent::Bytes {
                pid,
                bytes,
                outbound,
            } => {
                match shared.net_totals.lock() {
                    Ok(mut totals) => accumulate(&mut totals, pid, bytes, outbound),
                    Err(_) => eprintln!("network totals are unavailable after a panic"),
                }
                shared.net_etw_events.fetch_add(1, Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accumulate_tracks_rx_and_tx_per_pid() {
        let mut totals = HashMap::new();
        accumulate(&mut totals, 10, 100, true);
        accumulate(&mut totals, 10, 250, false);
        accumulate(&mut totals, 10, 50, true);
        accumulate(&mut totals, 0, 999, true);
        assert_eq!(totals.len(), 1);
        assert_eq!(
            totals.get(&10),
            Some(&NetTotals {
                rx_bytes: 250,
                tx_bytes: 150
            })
        );
    }
}
