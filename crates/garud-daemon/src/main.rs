//! Garud background engine.
//!
//! In `--console` mode the daemon runs the 1 Hz sampler, the tiered SQLite
//! history store, and the Named Pipe server on `\\.\pipe\garud_ipc`.
//!
//! Windows FFI stays inside `src/winapi/`.

mod activity_events;
mod alerts;
mod auto_rules;
mod controls;
mod disk_listener;
mod dns;
mod etw_listener;
mod events;
mod filelock;
mod firewall;
mod icons;
mod insights;
mod knowledge;
mod net_listener;
mod pipe_server;
mod privacy;
mod sampler;
mod service;
mod signature;
mod store;
mod tamper;
mod winapi;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use core_ipc::{EventPin, PIPE_NAME, PROTOCOL_VERSION, SERVICE_NAME};

use crate::knowledge::KnowledgeBase;
use crate::sampler::Sampler;
use crate::service::Shared;
use crate::store::Store;

const ROLLUP_1M_RETENTION_DAYS: u32 = 30;

const SERVICE_DISPLAY_NAME: &str = "Garud System Monitor";
const SERVICE_DESCRIPTION: &str =
    "Garud local system monitor, forensic process inspector, and per-app firewall engine.";

/// How the daemon was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    /// Started by the Windows Service Control Manager.
    Service,
    /// Started from a terminal for development and testing.
    Console,
    /// Installs `GarudService` as an auto-start `LocalSystem` service.
    InstallService,
    /// Stops (if running) and removes `GarudService`, optionally keeping IFEO blocks.
    UninstallService { keep_blocks: bool },
    /// Starts the installed `GarudService`.
    StartService,
    /// Stops the running `GarudService`.
    StopService,
}

fn parse_run_mode(args: impl IntoIterator<Item = String>) -> RunMode {
    let args: Vec<String> = args.into_iter().collect();
    let keep_blocks = args.iter().any(|a| a == "--keep-blocks");
    for arg in &args {
        match arg.as_str() {
            "--console" => return RunMode::Console,
            "--install-service" => return RunMode::InstallService,
            "--uninstall-service" => return RunMode::UninstallService { keep_blocks },
            "--start-service" => return RunMode::StartService,
            "--stop-service" => return RunMode::StopService,
            _ => {}
        }
    }
    RunMode::Service
}

fn main() -> ExitCode {
    match parse_run_mode(std::env::args().skip(1)) {
        RunMode::Console => run_console(),
        RunMode::Service => run_service(),
        RunMode::InstallService => run_install_service(),
        RunMode::UninstallService { keep_blocks } => run_uninstall_service(keep_blocks),
        RunMode::StartService => run_start_service(),
        RunMode::StopService => run_stop_service(),
    }
}

fn run_service() -> ExitCode {
    let result = winapi::scm::run_service_dispatcher(SERVICE_NAME, |reporter| {
        let code = run_engine(
            true,
            |shared| {
                let stop_shared = Arc::clone(shared);
                let already_stopping = reporter.attach_stop_callback(move || {
                    stop_shared.shutdown.store(true, Ordering::Relaxed);
                });
                if !already_stopping {
                    reporter.report_running();
                }
            },
            || reporter.report_stop_pending(),
        );
        if code == ExitCode::SUCCESS {
            0
        } else {
            1
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            if let Ok(dir) = data_dir() {
                append_runtime_log(&dir, &format!("service dispatcher failed: {err}"));
            }
            ExitCode::FAILURE
        }
    }
}

fn run_install_service() -> ExitCode {
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(err) => {
            eprintln!("cannot resolve current executable path: {err}");
            return ExitCode::FAILURE;
        }
    };
    match winapi::scm::install_service(SERVICE_NAME, SERVICE_DISPLAY_NAME, SERVICE_DESCRIPTION, &exe)
    {
        Ok(()) => {
            println!("installed {SERVICE_NAME} ({})", exe.display());
            println!("start type: Automatic (LocalSystem) with restart recovery (5s, 15s, 60s)");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn revert_garud_ifeo_blocks() {
    let Ok(dir) = data_dir() else {
        return;
    };
    let db_path = dir.join("garud.db");
    if !db_path.exists() {
        return;
    }
    let Ok(store) = Store::open(&db_path) else {
        eprintln!("warning: could not open {} to inspect IFEO launch blocks", db_path.display());
        return;
    };
    let Ok(disabled) = store.load_disabled_apps() else {
        return;
    };
    if disabled.is_empty() {
        return;
    }
    let mut removed = 0usize;
    for app in disabled {
        match winapi::registry::delete_ifeo_debugger(&app, winapi::process::is_garud_ifeo_command) {
            Ok(winapi::registry::IfeoCleanup::Removed) => {
                println!("reverted Garud IFEO launch block for {app}");
                removed += 1;
            }
            Ok(winapi::registry::IfeoCleanup::Absent) => {}
            Ok(winapi::registry::IfeoCleanup::SkippedThirdParty(cmd)) => {
                println!("kept non-Garud IFEO Debugger for {app}: {cmd}");
            }
            Err(err) => {
                eprintln!("warning: failed to revert IFEO block for {app}: {err}");
            }
        }
    }
    if removed > 0 {
        println!("reverted {removed} Garud launch block(s)");
    }
}

fn run_uninstall_service(keep_blocks: bool) -> ExitCode {
    let code = match winapi::scm::uninstall_service(SERVICE_NAME) {
        Ok(()) => {
            println!("uninstalled {SERVICE_NAME}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    };
    if keep_blocks {
        println!("--keep-blocks set: leaving any Garud IFEO launch blocks untouched");
    } else {
        revert_garud_ifeo_blocks();
    }
    code
}

fn run_start_service() -> ExitCode {
    match winapi::scm::start_service(SERVICE_NAME) {
        Ok(true) => {
            println!("started {SERVICE_NAME}");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("{SERVICE_NAME} is already running");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn run_stop_service() -> ExitCode {
    match winapi::scm::stop_service(SERVICE_NAME) {
        Ok(true) => {
            println!("stopped {SERVICE_NAME}");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("{SERVICE_NAME} is not running");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

fn unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or(0)
}

fn data_dir() -> Result<PathBuf, String> {
    core_ipc::data_dir()
}

const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB

/// Rotates `log_path` to `<log_path>.1` when it reaches `max_bytes`.
fn rotate_log_if_needed(log_path: &Path, max_bytes: u64) {
    let size = match std::fs::metadata(log_path) {
        Ok(meta) => meta.len(),
        Err(_) => return,
    };
    if size < max_bytes {
        return;
    }
    let backup = log_path.with_extension("log.1");
    let _ = std::fs::remove_file(&backup);
    if let Err(err) = std::fs::rename(log_path, &backup) {
        eprintln!("cannot rotate {}: {err}", log_path.display());
    }
}

/// Appends one line to `data\logs\daemon.log` beside the executable.
///
/// Rotates to `daemon.log.1` once past ~5 MiB. A read-only folder is reported
/// as a warning; logging never stops the daemon.
fn append_runtime_log(dir: &Path, message: &str) {
    let log_dir = dir.join("logs");
    if let Err(err) = std::fs::create_dir_all(&log_dir) {
        eprintln!("cannot create log folder {}: {err}", log_dir.display());
        return;
    }
    let log_path = log_dir.join("daemon.log");
    rotate_log_if_needed(&log_path, MAX_LOG_BYTES);
    let line = format!("[{}] {message}\n", unix_ms());
    let result = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .and_then(|mut file| {
            use std::io::Write;
            file.write_all(line.as_bytes())
        });
    if let Err(err) = result {
        eprintln!("cannot write {}: {err}", log_path.display());
    }
}

fn seed_running_processes(store: &Store, now_ms: i64) {
    let raw_list = winapi::process::raw_processes();
    for raw in raw_list {
        if raw.pid == 0 {
            continue;
        }
        let info = winapi::process::details(raw.pid);
        let image_path = info
            .as_ref()
            .map(|d| winapi::etw::nt_to_dos_path(&d.image_path))
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| raw.name.clone());
        let record = core_ipc::ProcessRecord {
            pid: raw.pid,
            parent_pid: raw.parent_pid,
            image_path,
            command_line: info
                .as_ref()
                .map(|d| d.command_line.clone())
                .unwrap_or_default(),
            working_directory: info
                .as_ref()
                .map(|d| d.working_directory.clone())
                .unwrap_or_default(),
            start_time_ms: info
                .as_ref()
                .map(|d| d.start_time_ms)
                .filter(|&t| t > 0)
                .unwrap_or(now_ms),
            end_time_ms: None,
            exit_code: None,
            user: info
                .as_ref()
                .map(|d| d.user.clone())
                .unwrap_or_default(),
            session_id: info.as_ref().map(|d| d.session_id).unwrap_or(0),
            integrity: info
                .as_ref()
                .map(|d| d.integrity)
                .unwrap_or_default(),
            signature: core_ipc::SignatureStatus::Unsigned,
            publisher: None,
        };
        let _ = store.insert_process_start(&record);
    }
}

fn run_console() -> ExitCode {
    run_engine(false, |_| {}, || {})
}

fn run_engine(
    is_service: bool,
    on_running: impl FnOnce(&Arc<Shared>),
    on_stopping: impl FnOnce(),
) -> ExitCode {
    let mode_label = if is_service { "service" } else { "console" };
    let dir = match data_dir() {
        Ok(dir) => dir,
        Err(err) => {
            eprintln!("cannot locate the Garud data folder: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = std::fs::create_dir_all(&dir) {
        eprintln!(
            "cannot create Garud data folder {}: {err}\n\
             Garud stores garud.db, rules.toml, knowledge.db, and logs under `%ProgramData%\\Garud` (installed mode) \
             or `<exe_dir>\\data` (portable mode). Ensure the folder is writable, then start it again.",
            dir.display()
        );
        return ExitCode::FAILURE;
    }
    if core_ipc::is_installed_mode() {
        if let Err(err) = winapi::pipe::secure_installed_data_dir(&dir) {
            eprintln!(
                "warning: could not tighten permissions on {}: {err}",
                dir.display()
            );
        }
    }
    if let Err(err) = std::fs::create_dir_all(dir.join("logs")) {
        eprintln!(
            "warning: cannot create log folder {}: {err}; errors will appear on the console only",
            dir.join("logs").display()
        );
    }
    let db_path = dir.join("garud.db");
    append_runtime_log(
        &dir,
        &format!(
            "starting garud-daemon {PROTOCOL_VERSION} in {mode_label} mode; database={}",
            db_path.display()
        ),
    );
    let store = match Store::open(&db_path) {
        Ok(store) => store,
        Err(err) => {
            let message = format!(
                "cannot open {}: {err}\n\
                 The portable data folder may be read-only. Place Garud in a writable folder or grant write access.",
                db_path.display()
            );
            eprintln!("{message}");
            append_runtime_log(&dir, &format!("startup failed: {message}"));
            return ExitCode::FAILURE;
        }
    };
    // Rows left open by a previous run get an end time now, then seed all
    // currently running processes so paused queries see the full live set (~250+)
    // instead of only processes spawned after daemon startup.
    let startup_ms = unix_ms();
    if let Err(err) = store.close_open_processes(startup_ms) {
        eprintln!("cannot close stale process rows: {err}");
    }
    seed_running_processes(&store, startup_ms);

    // Rule Set 1.3: Left Shift at startup selects passive bypass mode.
    let bypass = winapi::left_shift_held();
    let mut shared = Shared::new(store);

    let rules_path = dir.join("rules.toml");
    let rules_state = auto_rules::initial_state(&rules_path);
    if let Some(err) = &rules_state.error {
        eprintln!("auto-rules load error: {err}");
        append_runtime_log(&dir, &format!("auto-rules load error: {err}"));
    }
    shared.auto_rules = Mutex::new(rules_state);
    shared.alert_prefs = Mutex::new(alerts::load_state(&dir.join("alerts.toml")));
    match KnowledgeBase::create(&dir.join("knowledge.db")) {
        Ok(kb) => shared.knowledge = Some(kb),
        Err(err) => {
            eprintln!("knowledge base unavailable: {err}");
            append_runtime_log(&dir, &format!("knowledge base unavailable: {err}"));
        }
    }

    let shared = Arc::new(shared);
    shared.enforcement_enabled.store(!bypass, Ordering::Relaxed);
    shared.passive_bypass.store(bypass, Ordering::Relaxed);

    if !is_service {
        println!("garud-daemon {PROTOCOL_VERSION} in console mode");
        println!("service name: {SERVICE_NAME}");
        println!("pipe: {PIPE_NAME}");
        println!("database: {}", db_path.display());
        if bypass {
            println!("Left Shift is held: passive bypass mode (monitor only)");
        }
    } else if bypass {
        append_runtime_log(
            &dir,
            "Left Shift is held: starting in passive bypass mode (monitor only)",
        );
    }

    // Loads saved rules into the dynamic WFP session unless bypass is active.
    firewall::startup(&shared);

    let sampler_shared = Arc::clone(&shared);
    let sampler_thread = thread::Builder::new()
        .name("sampler".into())
        .spawn(move || sampler_loop(sampler_shared, !is_service));
    if let Err(err) = sampler_thread {
        let msg = format!("cannot start sampler thread: {err}");
        eprintln!("{msg}");
        append_runtime_log(&dir, &msg);
        return ExitCode::FAILURE;
    }

    let pipe_shared = Arc::clone(&shared);
    let pipe_thread = thread::Builder::new()
        .name("pipe".into())
        .spawn(move || pipe_server::serve(PIPE_NAME, pipe_shared));
    if let Err(err) = pipe_thread {
        let msg = format!("cannot start pipe thread: {err}");
        eprintln!("{msg}");
        append_runtime_log(&dir, &msg);
        return ExitCode::FAILURE;
    }

    let etw_shared = Arc::clone(&shared);
    let etw_thread = thread::Builder::new()
        .name("etw".into())
        .spawn(move || etw_listener::run(etw_shared));
    if let Err(err) = etw_thread {
        eprintln!("cannot start ETW listener thread: {err}");
    }

    let net_shared = Arc::clone(&shared);
    let net_thread = thread::Builder::new()
        .name("net-etw".into())
        .spawn(move || net_listener::run(net_shared));
    if let Err(err) = net_thread {
        eprintln!("cannot start ETW network listener thread: {err}");
    }

    let disk_shared = Arc::clone(&shared);
    let disk_thread = thread::Builder::new()
        .name("disk-etw".into())
        .spawn(move || disk_listener::run(disk_shared));
    if let Err(err) = disk_thread {
        eprintln!("cannot start ETW disk listener thread: {err}");
    }

    let privacy_shared = Arc::clone(&shared);
    if let Err(err) = thread::Builder::new()
        .name("privacy".into())
        .spawn(move || privacy::run(privacy_shared))
    {
        eprintln!("cannot start privacy watchdog thread: {err}");
    }

    let tamper_shared = Arc::clone(&shared);
    if let Err(err) = thread::Builder::new()
        .name("tamper".into())
        .spawn(move || tamper::run(tamper_shared))
    {
        eprintln!("cannot start tamper watchdog thread: {err}");
    }

    let rules_shared = Arc::clone(&shared);
    if let Err(err) = thread::Builder::new()
        .name("auto-rules".into())
        .spawn(move || auto_rules::run(rules_shared))
    {
        let msg = format!("cannot start auto-rules thread: {err}");
        eprintln!("{msg}");
        append_runtime_log(&dir, &msg);
    }

    on_running(&shared);

    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }

    // Shutdown requested: clear firewall filters cleanly, then let the
    // process exit (which ends the sampler, pipe, ETW, and watchdog threads).
    on_stopping();
    if let Ok(mut firewall) = shared.firewall.lock() {
        firewall.clear();
    }
    // Graceful shutdown: truncate WAL cleanly while no UI clients are reading.
    if let Ok(store) = shared.store.lock() {
        if let Err(err) = store.checkpoint_truncate() {
            eprintln!("WAL truncate checkpoint on shutdown failed: {err}");
        }
    }
    append_runtime_log(&dir, &format!("garud-daemon shutting down ({mode_label} mode)"));
    if !is_service {
        println!("garud-daemon shutting down");
    }
    ExitCode::SUCCESS
}

fn sampler_loop(shared: Arc<Shared>, print_samples: bool) {
    let mut sampler = Sampler::new();
    let mut activity = activity_events::ActivityTracker::new();
    let mut ticks: u64 = 0;
    let mut last_heavy_ms: i64 = 0;
    let mut last_fast_ms: i64 = 0;

    loop {
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if shared.monitoring_paused.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        let now_ms = unix_ms();
        let last_hb = shared.last_ui_heartbeat_ms.load(Ordering::Relaxed);
        let ui_active = shared.ui_active.load(Ordering::Relaxed)
            && now_ms.saturating_sub(last_hb) <= 5_000;

        let fast_cadence = if ui_active {
            i64::from(shared.fast_interval_ms.load(Ordering::Relaxed)).clamp(250, 1000)
        } else {
            1000
        };
        let heavy_cadence: i64 = if ui_active { 1000 } else { 2000 };

        let heavy_due = last_heavy_ms == 0 || now_ms - last_heavy_ms >= heavy_cadence;
        if heavy_due {
            let mut sample = sampler.sample_with_flush(now_ms, || {
                let net_active = shared.net_etw_active.load(Ordering::Relaxed);
                let disk_active = shared.disk_etw_active.load(Ordering::Relaxed);
                // Flush both kernel ETW sessions *after* `PDH` + `GetIfTable2()`
                // closed the measurement window, then wait briefly until both
                // consumer threads finish draining (adaptive up to 120 ms).
                if disk_active {
                    winapi::disk_etw::flush_session();
                }
                if net_active {
                    winapi::net_etw::flush_session();
                }
                if disk_active || net_active {
                    let mut prev_disk = shared.disk_etw_events.load(Ordering::Acquire);
                    let mut prev_net = shared.net_etw_events.load(Ordering::Acquire);
                    let mut quiet_polls = 0u8;
                    for _ in 0..12 {
                        thread::sleep(Duration::from_millis(10));
                        let cur_disk = shared.disk_etw_events.load(Ordering::Acquire);
                        let cur_net = shared.net_etw_events.load(Ordering::Acquire);
                        if cur_disk == prev_disk && cur_net == prev_net {
                            quiet_polls += 1;
                            if quiet_polls >= 2 {
                                break;
                            }
                        } else {
                            quiet_polls = 0;
                            prev_disk = cur_disk;
                            prev_net = cur_net;
                        }
                    }
                }
                let net_totals = match shared.net_totals.lock() {
                    Ok(totals) => totals.clone(),
                    Err(_) => {
                        eprintln!("network totals are unavailable after a panic");
                        std::collections::HashMap::new()
                    }
                };
                let disk_totals = match shared.disk_totals.lock() {
                    Ok(totals) => totals.clone(),
                    Err(_) => {
                        eprintln!("disk totals are unavailable after a panic");
                        std::collections::HashMap::new()
                    }
                };
                (net_totals, net_active, disk_totals, disk_active)
            });
            activity.observe_heavy_tick(
                &shared,
                &sample.frame,
                &sample.processes,
                now_ms,
            );
            let events: Vec<EventPin> = match shared.recent_events.lock() {
                Ok(mut recent) => std::mem::take(&mut *recent),
                Err(_) => Vec::new(),
            };
            sample.frame.events = events;

            match shared.store.lock() {
                Ok(store) => {
                    if let Err(err) = store.insert_frame(&sample.frame) {
                        eprintln!("store insert failed: {err}");
                    }
                    if let Err(err) = store.maintain(now_ms) {
                        eprintln!("store maintenance failed: {err}");
                    }
                    if ticks % 60 == 0 {
                        if let Err(err) = store.prune(now_ms, ROLLUP_1M_RETENTION_DAYS) {
                            eprintln!("store prune failed: {err}");
                        }
                        if let Ok((busy, log_f, ckpt_f)) = store.checkpoint_passive() {
                            if busy != 0 || log_f > 4096 {
                                eprintln!(
                                    "WAL passive checkpoint: busy={busy} log={log_f} checkpointed={ckpt_f}"
                                );
                            }
                        }
                    }
                    if !ui_active && ticks > 0 && ticks % 300 == 0 {
                        let _ = store.checkpoint_truncate();
                    }
                }
                Err(_) => eprintln!("history store is unavailable after a panic"),
            }

            if let Ok(mut latest_frame) = shared.latest_frame.lock() {
                *latest_frame = Some(sample.frame.clone());
            }
            match shared.latest.lock() {
                Ok(mut latest) => *latest = Some(sample.clone()),
                Err(_) => eprintln!("latest sample is unavailable after a panic"),
            }

            if print_samples {
                print_sample(&sample);
            }
            last_heavy_ms = now_ms;
            last_fast_ms = now_ms;
            ticks = ticks.wrapping_add(1);
        } else if now_ms - last_fast_ms >= fast_cadence {
            let mut frame = sampler.sample_fast(now_ms);
            let events: Vec<EventPin> = match shared.recent_events.lock() {
                Ok(mut recent) => std::mem::take(&mut *recent),
                Err(_) => Vec::new(),
            };
            frame.events = events;
            if let Ok(mut latest_frame) = shared.latest_frame.lock() {
                *latest_frame = Some(frame);
            }
            last_fast_ms = now_ms;
        }

        let after_ms = unix_ms();
        let next_fast_at = last_fast_ms + fast_cadence;
        let next_heavy_at = last_heavy_ms + heavy_cadence;
        let next_wake = next_fast_at.min(next_heavy_at);
        let sleep_ms = (next_wake - after_ms).clamp(10, 1000) as u64;
        thread::sleep(Duration::from_millis(sleep_ms));
    }
}

fn print_sample(sample: &sampler::Sample) {
    let frame = &sample.frame;
    println!(
        "t={} cpu={:.1}% temp={} ram={:.0}MB gpu={:.0}% disk={:.0}/{:.0}KB/s net={:.0}/{:.0}KB/s bat={} procs={}",
        frame.timestamp_ms,
        frame.cpu.usage_percent,
        frame
            .cpu
            .package_temp_c
            .map(|temp| format!("{temp:.1}C"))
            .unwrap_or_else(|| "n/a".to_string()),
        frame.memory.ram_used_bytes as f64 / 1_048_576.0,
        frame.gpu.usage_percent,
        frame.disk.read_bytes_per_sec as f64 / 1024.0,
        frame.disk.write_bytes_per_sec as f64 / 1024.0,
        frame.network.down_bytes_per_sec as f64 / 1024.0,
        frame.network.up_bytes_per_sec as f64 / 1024.0,
        frame
            .battery
            .percent
            .map(|percent| format!("{percent:.0}%"))
            .unwrap_or_else(|| "n/a".to_string()),
        sample.processes.len(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_flag_selects_console_mode() {
        let args = vec!["--console".to_string()];
        assert_eq!(parse_run_mode(args), RunMode::Console);
    }

    #[test]
    fn no_flag_selects_service_mode() {
        assert_eq!(parse_run_mode(Vec::new()), RunMode::Service);
    }

    #[test]
    fn service_management_flags_parse() {
        assert_eq!(
            parse_run_mode(vec!["--install-service".to_string()]),
            RunMode::InstallService
        );
        assert_eq!(
            parse_run_mode(vec!["--uninstall-service".to_string()]),
            RunMode::UninstallService { keep_blocks: false }
        );
        assert_eq!(
            parse_run_mode(vec![
                "--uninstall-service".to_string(),
                "--keep-blocks".to_string(),
            ]),
            RunMode::UninstallService { keep_blocks: true }
        );
        assert!(winapi::process::is_garud_ifeo_command(
            r"C:\Windows\System32\cmd.exe /c exit"
        ));
        assert!(winapi::process::is_garud_ifeo_command("cmd.exe /c exit"));
        assert!(!winapi::process::is_garud_ifeo_command(
            r"C:\Tools\windbg.exe -g"
        ));
        assert!(!winapi::process::is_garud_ifeo_command(""));
        assert_eq!(
            parse_run_mode(vec!["--start-service".to_string()]),
            RunMode::StartService
        );
        assert_eq!(
            parse_run_mode(vec!["--stop-service".to_string()]),
            RunMode::StopService
        );
    }

    #[test]
    fn data_dir_is_portable_beside_exe() {
        let exe = std::env::current_exe().expect("current exe");
        let dir = data_dir().expect("data dir");
        assert_eq!(
            dir.file_name().and_then(|name| name.to_str()),
            Some(core_ipc::DATA_DIR)
        );
        assert_eq!(dir.parent(), exe.parent());
    }

    #[test]
    fn rotate_log_moves_oversized_file_to_backup() {
        let dir = std::env::temp_dir().join(format!(
            "garud_log_rotate_{}_{}",
            std::process::id(),
            unix_ms()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let log_path = dir.join("daemon.log");
        let backup = dir.join("daemon.log.1");

        std::fs::write(&log_path, vec![b'a'; 64]).expect("write small log");
        rotate_log_if_needed(&log_path, 128);
        assert!(log_path.exists());
        assert!(!backup.exists());

        std::fs::write(&log_path, vec![b'b'; 200]).expect("write large log");
        rotate_log_if_needed(&log_path, 128);
        assert!(!log_path.exists());
        assert_eq!(std::fs::metadata(&backup).expect("backup meta").len(), 200);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
