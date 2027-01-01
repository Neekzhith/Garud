//! Human-readable rendering for CLI commands and the local MCP server.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use core_ipc::{
    AppInsight, AuditEntry, AutoRule, EventPin, FileLockInfo, ProcessRecord, ProcessSample,
    RuleSet, SocketEndpoint, SocketRecord, TelemetryFrame,
};

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

/// Formats epoch milliseconds as `YYYY-MM-DD HH:MM:SS.mmm UTC`.
pub fn format_timestamp_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{millis:03} UTC")
}

/// Formats a byte count with binary units.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Formats a byte-per-second rate.
pub fn format_rate(bytes_per_sec: u64) -> String {
    format!("{}/s", format_bytes(bytes_per_sec))
}

fn format_temp(temp_c: Option<f32>) -> String {
    temp_c
        .map(|value| format!("{value:.1} C"))
        .unwrap_or_else(|| "n/a".to_string())
}

fn format_battery(frame: &TelemetryFrame) -> String {
    let Some(percent) = frame.battery.percent else {
        return "not present".to_string();
    };
    let mut parts = vec![format!("{percent:.0}%")];
    match frame.battery.on_ac_power {
        Some(true) => parts.push("on AC".to_string()),
        Some(false) => parts.push("on battery".to_string()),
        None => {}
    }
    match frame.battery.charging {
        Some(true) => parts.push("charging".to_string()),
        Some(false) => parts.push("not charging".to_string()),
        None => {}
    }
    parts.join(", ")
}

/// One-line event description used by the timeline and history output.
pub fn event_line(pin: &EventPin) -> String {
    format!(
        "{} [{:?}] {} - {}",
        format_timestamp_ms(pin.timestamp_ms),
        pin.kind,
        if pin.subject.trim().is_empty() {
            "(unknown)"
        } else {
            pin.subject.as_str()
        },
        pin.detail
    )
}

/// Snapshot output covering every telemetry lane, GPU adapters, and process count.
pub fn snapshot_text(frame: &TelemetryFrame) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "time: {}",
        format_timestamp_ms(frame.timestamp_ms)
    );
    let _ = writeln!(
        out,
        "CPU: {:.1}% | package temp: {}",
        frame.cpu.usage_percent,
        format_temp(frame.cpu.package_temp_c)
    );
    let _ = writeln!(
        out,
        "Memory: {} used / {} total | compressed/cached: {} | pagefile: {}",
        format_bytes(frame.memory.ram_used_bytes),
        format_bytes(frame.memory.ram_total_bytes),
        format_bytes(frame.memory.compressed_cached_bytes),
        format_bytes(frame.memory.pagefile_used_bytes)
    );
    let _ = writeln!(
        out,
        "GPU: {:.1}% | VRAM: {} / {} | temp: {}",
        frame.gpu.usage_percent,
        format_bytes(frame.gpu.vram_used_bytes),
        format_bytes(frame.gpu.vram_total_bytes),
        format_temp(frame.gpu.temp_c)
    );
    if frame.gpu.adapters.is_empty() {
        let _ = writeln!(out, "GPU adapters: none reported");
    } else {
        let _ = writeln!(out, "GPU adapters ({}):", frame.gpu.adapters.len());
        for adapter in &frame.gpu.adapters {
            let name = if adapter.name.trim().is_empty() {
                "(unnamed)"
            } else {
                adapter.name.as_str()
            };
            let _ = writeln!(
                out,
                "  #{} {} [{}] luid={} util={:.1}% vram={} / {} temp={}",
                adapter.index,
                name,
                if adapter.is_discrete {
                    "discrete"
                } else {
                    "integrated"
                },
                if adapter.luid.trim().is_empty() {
                    "-"
                } else {
                    adapter.luid.as_str()
                },
                adapter.util_pct,
                format_bytes(adapter.vram_used_mb.saturating_mul(1024 * 1024)),
                format_bytes(adapter.vram_total_mb.saturating_mul(1024 * 1024)),
                format_temp(adapter.temp_c)
            );
        }
    }
    let _ = writeln!(
        out,
        "Disk: read {} | write {}",
        format_rate(frame.disk.read_bytes_per_sec),
        format_rate(frame.disk.write_bytes_per_sec)
    );
    let _ = writeln!(
        out,
        "Network: down {} | up {}",
        format_rate(frame.network.down_bytes_per_sec),
        format_rate(frame.network.up_bytes_per_sec)
    );
    let _ = writeln!(out, "Battery: {}", format_battery(frame));
    let _ = writeln!(out, "Processes: {}", frame.process_count);
    let _ = writeln!(out, "Events on frame: {}", frame.events.len());
    for pin in &frame.events {
        let _ = writeln!(out, "  {}", event_line(pin));
    }
    out
}

/// Table of process records for `garud processes`.
pub fn processes_text(records: &[ProcessRecord], verbose: bool) -> String {
    let mut out = String::new();
    if records.is_empty() {
        out.push_str("(no processes reported)\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<7} {:<7} {:<18} {:>7} {:<10} {:<10} {:<22} IMAGE",
        "PID", "PPID", "USER", "SESSION", "INTEGRITY", "SIGNATURE", "PUBLISHER"
    );
    for record in records {
        let _ = writeln!(
            out,
            "{:<7} {:<7} {:<18} {:>7} {:<10} {:<10} {:<22} {}{}",
            record.pid,
            record.parent_pid,
            record.user,
            record.session_id,
            format!("{:?}", record.integrity),
            format!("{:?}", record.signature),
            record.publisher.as_deref().unwrap_or("-"),
            record.image_path,
            if record.is_protected() {
                " [protected]"
            } else {
                ""
            }
        );
        if verbose {
            let _ = writeln!(
                out,
                "        started: {}{}",
                format_timestamp_ms(record.start_time_ms),
                record
                    .end_time_ms
                    .map(|end| format!(" | ended: {}", format_timestamp_ms(end)))
                    .unwrap_or_default()
            );
            let _ = writeln!(
                out,
                "        command: {}",
                if record.command_line.trim().is_empty() {
                    "-"
                } else {
                    record.command_line.as_str()
                }
            );
            let _ = writeln!(
                out,
                "        cwd: {}{}",
                if record.working_directory.trim().is_empty() {
                    "-"
                } else {
                    record.working_directory.as_str()
                },
                record
                    .exit_code
                    .map(|code| format!(" | exit code: {code}"))
                    .unwrap_or_default()
            );
        }
    }
    out
}

fn net_rate(value: Option<u64>) -> String {
    value.map(format_rate).unwrap_or_else(|| "n/a".to_string())
}

/// Table of per-process resource samples.
pub fn process_samples_text(samples: &[ProcessSample], sort_by_cpu: bool) -> String {
    let mut out = String::new();
    if samples.is_empty() {
        out.push_str("(no process samples)\n");
        return out;
    }
    let mut rows: Vec<&ProcessSample> = samples.iter().collect();
    if sort_by_cpu {
        rows.sort_by(|a, b| {
            b.cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.ram_bytes.cmp(&a.ram_bytes))
                .then_with(|| a.pid.cmp(&b.pid))
        });
    } else {
        rows.sort_by_key(|sample| sample.pid);
    }
    let _ = writeln!(
        out,
        "{:<7} {:<7} {:<26} {:>7} {:>11} {:>11} {:>11} {:>11} {:>11}",
        "PID", "PPID", "NAME", "CPU%", "RAM", "DISK R/s", "DISK W/s", "NET D/s", "NET U/s"
    );
    for sample in rows {
        let _ = writeln!(
            out,
            "{:<7} {:<7} {:<26} {:>6.1}% {:>11} {:>11} {:>11} {:>11} {:>11}",
            sample.pid,
            sample.parent_pid,
            sample.name,
            sample.cpu_percent,
            format_bytes(sample.ram_bytes),
            format_rate(sample.disk_read_bytes_per_sec),
            format_rate(sample.disk_write_bytes_per_sec),
            net_rate(sample.net_down_bytes_per_sec),
            net_rate(sample.net_up_bytes_per_sec)
        );
    }
    out
}

/// Table of history frames.
pub fn history_text(frames: &[TelemetryFrame]) -> String {
    let mut out = String::new();
    if frames.is_empty() {
        out.push_str("(no history frames in that range)\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<24} {:>6} {:>8} {:>11} {:>6} {:>11} {:>11} {:>11} {:>11} {:>6}",
        "TIME", "CPU%", "TEMP", "RAM", "GPU%", "DISK R/s", "DISK W/s", "NET D/s", "NET U/s", "PROCS"
    );
    for frame in frames {
        let _ = writeln!(
            out,
            "{:<24} {:>5.1}% {:>8} {:>11} {:>5.1}% {:>11} {:>11} {:>11} {:>11} {:>6}",
            format_timestamp_ms(frame.timestamp_ms),
            frame.cpu.usage_percent,
            format_temp(frame.cpu.package_temp_c),
            format_bytes(frame.memory.ram_used_bytes),
            frame.gpu.usage_percent,
            format_rate(frame.disk.read_bytes_per_sec),
            format_rate(frame.disk.write_bytes_per_sec),
            format_rate(frame.network.down_bytes_per_sec),
            format_rate(frame.network.up_bytes_per_sec),
            frame.process_count
        );
    }
    out
}

/// Event list output.
pub fn events_text(events: &[EventPin]) -> String {
    if events.is_empty() {
        return "(no events in that range)\n".to_string();
    }
    let mut out = String::new();
    for pin in events {
        let _ = writeln!(out, "{}", event_line(pin));
    }
    out
}

fn endpoint_text(endpoint: &SocketEndpoint) -> String {
    if endpoint.address.trim().is_empty() || endpoint.port == 0 {
        return "-".to_string();
    }
    if endpoint.address.contains(':') {
        format!("[{}]:{}", endpoint.address, endpoint.port)
    } else {
        format!("{}:{}", endpoint.address, endpoint.port)
    }
}

/// Live socket table.
pub fn sockets_text(sockets: &[SocketRecord]) -> String {
    let mut out = String::new();
    if sockets.is_empty() {
        out.push_str("(no sockets reported)\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<7} {:<5} {:<40} {:<40} {:<12} DOMAIN",
        "PID", "PROTO", "LOCAL", "REMOTE", "STATE"
    );
    for socket in sockets {
        let _ = writeln!(
            out,
            "{:<7} {:<5} {:<40} {:<40} {:<12} {}",
            socket.pid,
            format!("{:?}", socket.protocol),
            endpoint_text(&socket.local),
            endpoint_text(&socket.remote),
            socket.state,
            socket.domain.as_deref().unwrap_or("-")
        );
    }
    out
}

/// Firewall rule set output.
pub fn rules_text(rules: &RuleSet) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "schema version: {}", rules.schema_version);
    let _ = writeln!(out, "rules: {}", rules.rules.len());
    for rule in &rules.rules {
        let blocked = if rule.blocked.is_empty() {
            "-".to_string()
        } else {
            rule.blocked
                .iter()
                .map(|target| target.label())
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(
            out,
            "- id={} app={} mode={:?} enabled={} publisher={} blocked=[{}]",
            rule.id,
            rule.app_path,
            rule.mode,
            if rule.enabled { "yes" } else { "no" },
            rule.publisher.as_deref().unwrap_or("-"),
            blocked
        );
    }
    if rules.rules.is_empty() {
        out.push_str("(no firewall rules)\n");
    }
    out
}

/// Auto-rule state and load error output.
pub fn auto_rules_text(rules: &[AutoRule], error: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(err) = error {
        let _ = writeln!(out, "last load error: {err}");
    }
    let _ = writeln!(out, "auto-rules: {}", rules.len());
    for rule in rules {
        let triggers = if rule.triggers.is_empty() {
            "always".to_string()
        } else {
            rule.triggers
                .iter()
                .map(|trigger| format!("{trigger:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let priority = rule
            .priority
            .map(|priority| format!("{priority:?}"))
            .unwrap_or_else(|| "-".to_string());
        let affinity = rule
            .affinity
            .map(|mask| format!("0x{mask:X}"))
            .unwrap_or_else(|| "-".to_string());
        let _ = writeln!(
            out,
            "- id={} exe={} path={} publisher={} triggers=[{}] priority={} affinity={} ecoqos={} enabled={}",
            rule.id,
            rule.exe,
            rule.path.as_deref().unwrap_or("-"),
            rule.publisher.as_deref().unwrap_or("-"),
            triggers,
            priority,
            affinity,
            if rule.ecoqos { "yes" } else { "no" },
            if rule.enabled { "yes" } else { "no" }
        );
    }
    if rules.is_empty() {
        out.push_str("(no auto-rules)\n");
    }
    out
}

/// Audit log output.
pub fn audit_text(entries: &[AuditEntry]) -> String {
    let mut out = String::new();
    if entries.is_empty() {
        out.push_str("(audit log is empty)\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<24} {:<12} {:<20} {:>7} {:<8} DETAIL",
        "TIME", "ACTOR", "ACTION", "PID", "RESULT"
    );
    for entry in entries {
        let _ = writeln!(
            out,
            "{:<24} {:<12} {:<20} {:>7} {:<8} {}",
            format_timestamp_ms(entry.timestamp_ms),
            entry.actor,
            entry.action,
            entry
                .target_pid
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| "-".to_string()),
            if entry.accepted { "accepted" } else { "refused" },
            entry.detail
        );
    }
    out
}

/// Offline PE version info and knowledge-base reference data.
pub fn insight_text(insight: &AppInsight) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "path: {}", insight.path);
    match &insight.file_version {
        Some(info) => {
            out.push_str("file data (PE VS_VERSION_INFO):\n");
            let _ = writeln!(
                out,
                "  product: {}",
                if info.product_name.trim().is_empty() {
                    "-"
                } else {
                    info.product_name.as_str()
                }
            );
            let _ = writeln!(
                out,
                "  company: {}",
                if info.company_name.trim().is_empty() {
                    "-"
                } else {
                    info.company_name.as_str()
                }
            );
            let _ = writeln!(
                out,
                "  description: {}",
                if info.file_description.trim().is_empty() {
                    "-"
                } else {
                    info.file_description.as_str()
                }
            );
            let _ = writeln!(
                out,
                "  version: {}",
                if info.file_version.trim().is_empty() {
                    "-"
                } else {
                    info.file_version.as_str()
                }
            );
            if !info.product_version.trim().is_empty() {
                let _ = writeln!(out, "  product version: {}", info.product_version);
            }
            if !info.original_filename.trim().is_empty() {
                let _ = writeln!(out, "  original name: {}", info.original_filename);
            }
            if !info.legal_copyright.trim().is_empty() {
                let _ = writeln!(out, "  copyright: {}", info.legal_copyright);
            }
        }
        None => out.push_str("file data (PE VS_VERSION_INFO): unavailable\n"),
    }
    if let Some(sha) = &insight.sha256 {
        let _ = writeln!(out, "sha256: {sha}");
    }
    if let Some(ts) = insight.created_ms {
        let _ = writeln!(out, "created_ms: {ts}");
    }
    if let Some(ts) = insight.modified_ms {
        let _ = writeln!(out, "modified_ms: {ts}");
    }
    if let Some(ts) = insight.first_seen_ms {
        let _ = writeln!(out, "first_seen_ms: {ts}");
    }
    match &insight.knowledge {
        Some(entry) => {
            out.push_str("reference data (knowledge base):\n");
            let _ = writeln!(out, "  binary: {}", entry.binary_name);
            let _ = writeln!(out, "  category: {}", entry.category);
            let _ = writeln!(out, "  description: {}", entry.description);
        }
        None => out.push_str("reference data (knowledge base): no entry\n"),
    }
    out
}

/// File lock finder output.
pub fn file_locks_text(path: &str, locks: &[FileLockInfo]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "path: {path}");
    if locks.is_empty() {
        out.push_str("(no open handles found)\n");
        return out;
    }
    let _ = writeln!(
        out,
        "{:<7} {:<24} {:>10} {:<10} RESOLVED PATH",
        "PID", "PROCESS", "HANDLE", "TYPE"
    );
    for lock in locks {
        let _ = writeln!(
            out,
            "{:<7} {:<24} {:>10} {:<10} {}",
            lock.pid, lock.name, lock.handle_value, lock.kind, lock.path
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ipc::{
        CpuSample, EventKind, GpuAdapterSample, GpuSample, ProcessSample, TelemetryFrame,
    };

    #[test]
    fn timestamp_formats_epoch_and_later_dates() {
        assert_eq!(format_timestamp_ms(0), "1970-01-01 00:00:00.000 UTC");
        assert_eq!(
            format_timestamp_ms(1_700_000_000_123),
            "2023-11-14 22:13:20.123 UTC"
        );
    }

    #[test]
    fn byte_units_are_readable() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
    }

    #[test]
    fn snapshot_includes_adapters_process_count_and_events() {
        let frame = TelemetryFrame {
            timestamp_ms: 0,
            cpu: CpuSample {
                usage_percent: 12.5,
                package_temp_c: Some(48.0),
                per_core_percent: Vec::new(),
            },
            gpu: GpuSample {
                usage_percent: 25.0,
                vram_used_bytes: 1024,
                vram_total_bytes: 2048,
                temp_c: Some(55.0),
                adapters: vec![GpuAdapterSample {
                    index: 0,
                    luid: "0x1234".to_string(),
                    name: "Demo GPU".to_string(),
                    is_discrete: true,
                    util_pct: 25.0,
                    vram_used_mb: 2,
                    vram_total_mb: 4,
                    temp_c: Some(55.0),
                }],
            },
            process_count: 42,
            events: vec![EventPin {
                timestamp_ms: 0,
                kind: EventKind::WebcamAccess,
                subject: "cam.exe".to_string(),
                detail: "camera started".to_string(),
            }],
            ..TelemetryFrame::default()
        };
        let text = snapshot_text(&frame);
        assert!(text.contains("Demo GPU"), "{text}");
        assert!(text.contains("Processes: 42"), "{text}");
        assert!(text.contains("WebcamAccess"), "{text}");
        assert!(text.contains("package temp: 48.0 C"), "{text}");
    }

    #[test]
    fn process_samples_sort_by_cpu_and_by_pid() {
        let sample = |pid: u32, cpu: f32| ProcessSample {
            pid,
            parent_pid: 0,
            name: format!("app{pid}.exe"),
            cpu_percent: cpu,
            ram_bytes: 1024,
            disk_read_bytes_per_sec: 0,
            disk_write_bytes_per_sec: 0,
            net_down_bytes_per_sec: None,
            net_up_bytes_per_sec: None,
            private_bytes: None,
            is_suspended: false,
            gpu_percent: 0.0,
            est_power_mw: None,
        };
        let samples = vec![sample(20, 50.0), sample(10, 5.0)];

        let by_cpu = process_samples_text(&samples, true);
        let pos_10 = by_cpu.find("app10.exe").expect("pid 10 row");
        let pos_20 = by_cpu.find("app20.exe").expect("pid 20 row");
        assert!(pos_20 < pos_10, "{by_cpu}");

        let by_pid = process_samples_text(&samples, false);
        let pos_10 = by_pid.find("app10.exe").expect("pid 10 row");
        let pos_20 = by_pid.find("app20.exe").expect("pid 20 row");
        assert!(pos_10 < pos_20, "{by_pid}");
    }
}
