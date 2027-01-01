//! Request handling shared by the pipe server.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use core_ipc::{
    check_version, ClientMessage, ErrorCode, EventKind, EventPin, IpcError, Request, Response,
    RuleSet, ServerMessage, TelemetryFrame, MAX_MANUAL_PIN_NOTE_LEN, PROTOCOL_VERSION,
};

const PROCESS_HISTORY_LIMIT: usize = 2000;

use crate::alerts;
use crate::auto_rules::{self, AutoRulesState};
use crate::controls;
use crate::disk_listener::DiskTotals;
use crate::dns::DnsCache;
use crate::filelock;
use crate::firewall::{self, Firewall};
use crate::icons::IconCache;
use crate::insights;
use crate::knowledge::KnowledgeBase;
use crate::net_listener::NetTotals;
use crate::sampler::Sample;
use crate::signature::SignatureCache;
use crate::store::Store;

/// Returns bounded exponential backoff delay (ms) for restarting a stopped ETW
/// session (e.g. after sleep/hibernate), capped at 30 seconds.
pub fn etw_restart_backoff_ms(attempt: u32) -> u64 {
    match attempt {
        0 => 1_000,
        1 => 2_000,
        2 => 5_000,
        3 => 10_000,
        _ => 30_000,
    }
}

/// Sleeps up to `total_ms` in 200 ms slices, returning `true` immediately when
/// `shared.shutdown` is asserted.
pub fn sleep_interruptible(shared: &Shared, total_ms: u64) -> bool {
    let mut remaining = total_ms;
    while remaining > 0 {
        if shared.shutdown.load(Ordering::Relaxed) {
            return true;
        }
        let step = remaining.min(200);
        std::thread::sleep(std::time::Duration::from_millis(step));
        remaining = remaining.saturating_sub(step);
    }
    shared.shutdown.load(Ordering::Relaxed)
}

/// State shared between the sampler thread, the ETW listeners, and pipe threads.
pub struct Shared {
    pub store: Mutex<Store>,
    pub latest: Mutex<Option<Sample>>,
    pub latest_frame: Mutex<Option<TelemetryFrame>>,
    pub fast_interval_ms: AtomicU32,
    pub ui_active: AtomicBool,
    pub last_ui_heartbeat_ms: AtomicI64,
    pub enforcement_enabled: AtomicBool,
    /// Left Shift startup bypass (Rule Set 1.3): monitor only.
    pub passive_bypass: AtomicBool,
    /// When `true`, sampling & detection are paused while IPC stays responsive.
    pub monitoring_paused: AtomicBool,
    pub signatures: SignatureCache,
    pub disabled_apps: Mutex<Vec<String>>,
    pub disabled_publishers: Mutex<Vec<String>>,
    pub rules: Mutex<RuleSet>,
    pub firewall: Mutex<Firewall>,
    pub dns_cache: Mutex<DnsCache>,
    pub net_totals: Mutex<HashMap<u32, NetTotals>>,
    /// `true` while the ETW network listener supplies per-process bytes.
    pub net_etw_active: AtomicBool,
    /// Monotonic counter incremented by `net-etw-consumer` per processed byte event.
    pub net_etw_events: AtomicU64,
    pub disk_totals: Mutex<HashMap<u32, DiskTotals>>,
    /// `true` while the kernel ETW DiskIo listener supplies physical per-process bytes.
    pub disk_etw_active: AtomicBool,
    /// Monotonic counter incremented by `disk-etw-consumer` per processed DiskIo event.
    pub disk_etw_events: AtomicU64,
    /// Set by `Request::Shutdown`; the main loop exits after clearing firewall filters.
    pub shutdown: AtomicBool,
    /// Event pins queued for the next live frame.
    pub recent_events: Mutex<Vec<EventPin>>,
    /// Shared per-app cooldown map for `UnsignedLaunch` events across ETW and polling.
    pub unsigned_last_ms: Mutex<HashMap<String, i64>>,
    /// Persisted set of normalized lowercase DOS `.exe` paths already observed.
    pub seen_apps: Mutex<HashSet<String>>,
    /// Shared PE version / SHA-256 fingerprint tracker across ETW and polling.
    pub version_tracker: Mutex<crate::activity_events::AppVersionTracker>,
    /// Last good auto-rules and the latest load error.
    pub auto_rules: Mutex<AutoRulesState>,
    /// Daemon-side alert preferences persisted in `data\alerts.toml`.
    pub alert_prefs: Mutex<alerts::AlertPrefsState>,
    /// Read-only offline knowledge base, opened at startup.
    pub knowledge: Option<KnowledgeBase>,
    /// Non-blocking cache of extracted 24x24 executable icons.
    pub icons: IconCache,
    /// Bounded on-demand SHA-256 cache for `GetAppInsights`.
    pub sha256_cache: insights::Sha256Cache,
}

/// Message returned when a non-elevated caller sends a privileged control command.
pub const ADMIN_REQUIRED_MESSAGE: &str =
    "Administrator rights are required for this action. Restart Garud UI as Administrator.";

/// Returns `true` for mutating/control IPC commands that require `LocalSystem`
/// or an elevated `Administrators` caller token. Read-only telemetry/status
/// commands remain accessible to interactive users (`IU`).
pub fn is_privileged_request(request: &Request) -> bool {
    matches!(
        request,
        Request::KillProcess { .. }
            | Request::KillTree { .. }
            | Request::SuspendProcess { .. }
            | Request::ResumeProcess { .. }
            | Request::DisableApp { .. }
            | Request::EnableApp { .. }
            | Request::DisablePublisher { .. }
            | Request::EnablePublisher { .. }
            | Request::SetAppRule(_)
            | Request::DeleteAppRule { .. }
            | Request::SetEnforcement { .. }
            | Request::SetMonitoringPaused { .. }
            | Request::UnlockFile { .. }
            | Request::SetAutoRule(_)
            | Request::DeleteAutoRule { .. }
            | Request::ReloadAutoRules
            | Request::SetAlertPrefs(_)
            | Request::CreateManualPin { .. }
            | Request::DeleteManualPin { .. }
            | Request::Shutdown
    )
}

fn privileged_action_name(request: &Request) -> &'static str {
    match request {
        Request::KillProcess { .. } => "KillProcess",
        Request::KillTree { .. } => "KillTree",
        Request::SuspendProcess { .. } => "SuspendProcess",
        Request::ResumeProcess { .. } => "ResumeProcess",
        Request::DisableApp { .. } => "DisableApp",
        Request::EnableApp { .. } => "EnableApp",
        Request::DisablePublisher { .. } => "DisablePublisher",
        Request::EnablePublisher { .. } => "EnablePublisher",
        Request::SetAppRule(_) => "SetAppRule",
        Request::DeleteAppRule { .. } => "DeleteAppRule",
        Request::SetEnforcement { .. } => "SetEnforcement",
        Request::SetMonitoringPaused { .. } => "SetMonitoringPaused",
        Request::UnlockFile { .. } => "UnlockFile",
        Request::SetAutoRule(_) => "SetAutoRule",
        Request::DeleteAutoRule { .. } => "DeleteAutoRule",
        Request::ReloadAutoRules => "ReloadAutoRules",
        Request::SetAlertPrefs(_) => "SetAlertPrefs",
        Request::CreateManualPin { .. } => "CreateManualPin",
        Request::DeleteManualPin { .. } => "DeleteManualPin",
        Request::Shutdown => "Shutdown",
        _ => "Control",
    }
}

impl Shared {
    /// Validates the protocol version and answers one request using the given
    /// authenticated pipe caller identity.
    pub fn respond_as(
        &self,
        message: ClientMessage,
        caller: &crate::winapi::pipe::CallerIdentity,
    ) -> ServerMessage {
        if let Err(err) = check_version(message.protocol_version) {
            return ServerMessage::new(Response::Error(err));
        }
        let _actor = controls::ScopedActor::new(caller.actor_label());
        if is_privileged_request(&message.request) && !caller.is_elevated {
            controls::audit(
                self,
                privileged_action_name(&message.request),
                None,
                false,
                "denied: administrator rights required",
            );
            return ServerMessage::new(Response::Error(IpcError::new(
                ErrorCode::Refused,
                ADMIN_REQUIRED_MESSAGE,
            )));
        }
        ServerMessage::new(self.handle(message.request))
    }

    /// Validates the protocol version, then answers one request (local test helper).
    #[cfg(test)]
    pub fn respond(&self, message: ClientMessage) -> ServerMessage {
        self.respond_as(message, &crate::winapi::pipe::CallerIdentity::for_local_test())
    }
}

impl Shared {
    pub fn new(store: Store) -> Self {
        let disabled_apps = store.load_disabled_apps().unwrap_or_default();
        let disabled_publishers = store.load_disabled_publishers().unwrap_or_default();
        let seen_apps = store.load_seen_apps().unwrap_or_default();
        let rules = store.load_rules().unwrap_or_else(|_| RuleSet::new_empty());
        let rules = if rules.validate().is_ok() {
            rules
        } else {
            RuleSet::new_empty()
        };
        Self {
            store: Mutex::new(store),
            latest: Mutex::new(None),
            latest_frame: Mutex::new(None),
            fast_interval_ms: AtomicU32::new(500),
            ui_active: AtomicBool::new(false),
            last_ui_heartbeat_ms: AtomicI64::new(0),
            enforcement_enabled: AtomicBool::new(true),
            passive_bypass: AtomicBool::new(false),
            monitoring_paused: AtomicBool::new(false),
            signatures: SignatureCache::new(),
            disabled_apps: Mutex::new(disabled_apps),
            disabled_publishers: Mutex::new(disabled_publishers),
            rules: Mutex::new(rules),
            firewall: Mutex::new(Firewall::new()),
            dns_cache: Mutex::new(DnsCache::new()),
            net_totals: Mutex::new(HashMap::new()),
            net_etw_active: AtomicBool::new(false),
            net_etw_events: AtomicU64::new(0),
            disk_totals: Mutex::new(HashMap::new()),
            disk_etw_active: AtomicBool::new(false),
            disk_etw_events: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            recent_events: Mutex::new(Vec::new()),
            unsigned_last_ms: Mutex::new(HashMap::new()),
            seen_apps: Mutex::new(seen_apps),
            version_tracker: Mutex::new(crate::activity_events::AppVersionTracker::default()),
            auto_rules: Mutex::new(AutoRulesState {
                path: PathBuf::new(),
                rules: Vec::new(),
                error: None,
            }),
            alert_prefs: Mutex::new(alerts::AlertPrefsState::default()),
            knowledge: None,
            icons: IconCache::new(),
            sha256_cache: insights::Sha256Cache::new(),
        }
    }

    fn handle(&self, request: Request) -> Response {
        match request {
            Request::Ping => Response::Pong {
                protocol_version: PROTOCOL_VERSION,
            },
            Request::GetSnapshot => {
                let mut frame = if let Ok(guard) = self.latest_frame.lock() {
                    guard.as_ref().cloned()
                } else {
                    None
                };
                if frame.is_none() {
                    let latest = match self.latest.lock() {
                        Ok(guard) => guard,
                        Err(_) => return internal("latest sample is unavailable"),
                    };
                    frame = latest.as_ref().map(|sample| sample.frame.clone());
                }
                match frame {
                    Some(mut frame) => {
                        frame.enforcement_enabled =
                            self.enforcement_enabled.load(Ordering::Relaxed);
                        frame.passive_bypass = self.passive_bypass.load(Ordering::Relaxed);
                        frame.monitoring_paused =
                            self.monitoring_paused.load(Ordering::Relaxed);
                        Response::Snapshot(Box::new(frame))
                    }
                    None => Response::Error(IpcError::new(
                        ErrorCode::NotFound,
                        "no sample has been collected yet",
                    )),
                }
            }
            Request::SetSamplingInterval { fast_ms, ui_active } => {
                let normalized = match fast_ms {
                    0..=375 => 250,
                    376..=750 => 500,
                    _ => 1000,
                };
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0);
                self.fast_interval_ms.store(normalized, Ordering::Relaxed);
                self.ui_active.store(ui_active, Ordering::Relaxed);
                self.last_ui_heartbeat_ms.store(now_ms, Ordering::Relaxed);
                Response::Ok
            }
            Request::GetAppIcons { items } => {
                Response::AppIcons(self.icons.fetch_or_queue(&items))
            }
            Request::ListProcessSamples => {
                let latest = match self.latest.lock() {
                    Ok(guard) => guard,
                    Err(_) => return internal("latest sample is unavailable"),
                };
                match latest.as_ref() {
                    Some(sample) => Response::ProcessSamples(sample.processes.clone()),
                    None => Response::ProcessSamples(Vec::new()),
                }
            }
            Request::ListProcesses => Response::Processes(controls::list_processes(self)),
            Request::ListProcessHistory { from_ms, to_ms } => {
                if to_ms < from_ms {
                    return Response::Error(IpcError::new(
                        ErrorCode::BadRequest,
                        "to_ms is before from_ms",
                    ));
                }
                let store = match self.store.lock() {
                    Ok(guard) => guard,
                    Err(_) => return internal("history store is unavailable"),
                };
                match store.list_process_history(from_ms, to_ms, PROCESS_HISTORY_LIMIT) {
                    Ok(rows) => Response::Processes(rows),
                    Err(err) => internal(&format!("process history query failed: {err}")),
                }
            }
            Request::KillProcess { pid } => controls::kill_process(self, pid),
            Request::KillTree { pid } => controls::kill_tree(self, pid),
            Request::SuspendProcess { pid } => controls::suspend_process(self, pid),
            Request::ResumeProcess { pid } => controls::resume_process(self, pid),
            Request::DisableApp { image_name } => controls::disable_app(self, &image_name),
            Request::EnableApp { image_name } => controls::enable_app(self, &image_name),
            Request::DisablePublisher { publisher } => {
                controls::disable_publisher(self, &publisher)
            }
            Request::EnablePublisher { publisher } => {
                controls::enable_publisher(self, &publisher)
            }
            Request::GetHistory {
                from_ms,
                to_ms,
                resolution,
            } => {
                if to_ms < from_ms {
                    return Response::Error(IpcError::new(
                        ErrorCode::BadRequest,
                        "to_ms is before from_ms",
                    ));
                }
                let store = match self.store.lock() {
                    Ok(guard) => guard,
                    Err(_) => return internal("history store is unavailable"),
                };
                match store.history(from_ms, to_ms, resolution) {
                    Ok(frames) => Response::History(frames),
                    Err(err) => internal(&format!("history query failed: {err}")),
                }
            }
            Request::ListEvents { from_ms, to_ms } => {
                if to_ms < from_ms {
                    return Response::Error(IpcError::new(
                        ErrorCode::BadRequest,
                        "to_ms is before from_ms",
                    ));
                }
                let store = match self.store.lock() {
                    Ok(guard) => guard,
                    Err(_) => return internal("event store is unavailable"),
                };
                match store.list_events(from_ms, to_ms) {
                    Ok(events) => Response::Events(events),
                    Err(err) => internal(&format!("event query failed: {err}")),
                }
            }
            Request::CreateManualPin { timestamp_ms, note } => {
                if timestamp_ms <= 0 {
                    return Response::Error(IpcError::new(
                        ErrorCode::BadRequest,
                        "timestamp_ms must be positive",
                    ));
                }
                let trimmed = note.trim();
                if trimmed.is_empty() {
                    return Response::Error(IpcError::new(
                        ErrorCode::BadRequest,
                        "pin note cannot be empty",
                    ));
                }
                if trimmed.chars().count() > MAX_MANUAL_PIN_NOTE_LEN {
                    return Response::Error(IpcError::new(
                        ErrorCode::BadRequest,
                        format!("pin note exceeds {MAX_MANUAL_PIN_NOTE_LEN} characters"),
                    ));
                }
                let pin = EventPin {
                    timestamp_ms,
                    kind: EventKind::ManualPin,
                    subject: "Manual pin".to_string(),
                    detail: trimmed.to_string(),
                };
                crate::events::record_event(self, &pin, None, Some("manual"));
                Response::Ok
            }
            Request::DeleteManualPin { timestamp_ms, note } => {
                let trimmed = note.trim();
                let deleted = match self.store.lock() {
                    Ok(store) => match store.delete_manual_pin(timestamp_ms, trimmed) {
                        Ok(n) => n,
                        Err(err) => return internal(&format!("pin delete failed: {err}")),
                    },
                    Err(_) => return internal("event store is unavailable"),
                };
                if let Ok(mut recent) = self.recent_events.lock() {
                    recent.retain(|p| {
                        !(p.kind == EventKind::ManualPin
                            && p.timestamp_ms == timestamp_ms
                            && p.detail == trimmed)
                    });
                }
                if deleted == 0 {
                    Response::Error(IpcError::new(ErrorCode::NotFound, "manual pin not found"))
                } else {
                    Response::Ok
                }
            }
            Request::GetAutoRules => match self.auto_rules.lock() {
                Ok(state) => Response::AutoRules {
                    rules: state.rules.clone(),
                    error: state.error.clone(),
                },
                Err(_) => internal("auto-rule state is unavailable"),
            },
            Request::ReloadAutoRules => match auto_rules::reload(self) {
                Ok(()) => Response::Ok,
                Err(message) => {
                    Response::Error(IpcError::new(ErrorCode::BadRequest, message))
                }
            },
            Request::SetAutoRule(rule) => match auto_rules::upsert_rule(self, *rule) {
                Ok(()) => match self.auto_rules.lock() {
                    Ok(state) => Response::AutoRules {
                        rules: state.rules.clone(),
                        error: state.error.clone(),
                    },
                    Err(_) => internal("auto-rule state is unavailable"),
                },
                Err(err) => Response::Error(err),
            },
            Request::DeleteAutoRule { id } => match auto_rules::delete_rule(self, &id) {
                Ok(()) => match self.auto_rules.lock() {
                    Ok(state) => Response::AutoRules {
                        rules: state.rules.clone(),
                        error: state.error.clone(),
                    },
                    Err(_) => internal("auto-rule state is unavailable"),
                },
                Err(err) => Response::Error(err),
            },
            Request::GetAlertPrefs => Response::AlertPrefs(alerts::current_prefs(self)),
            Request::SetAlertPrefs(prefs) => {
                let mut state = match self.alert_prefs.lock() {
                    Ok(guard) => guard,
                    Err(_) => return internal("alert preferences are unavailable"),
                };
                if let Err(err) = alerts::save_prefs(&state.path, &prefs) {
                    return internal(&err);
                }
                state.prefs = prefs.clone();
                Response::AlertPrefs(prefs)
            }
            Request::FindFileLocks { path } => match filelock::find_locks(&path) {
                Ok(locks) => Response::FileLocks(locks),
                Err(err) => Response::Error(err),
            },
            Request::UnlockFile {
                path,
                confirm,
                kill,
            } => filelock::unlock(self, &path, confirm, kill),
            Request::GetAppInsights { path } => insights::get_insights(self, &path),
            Request::ListSockets => Response::Sockets(firewall::list_sockets(self)),
            Request::ListRules => match self.rules.lock() {
                Ok(rules) => Response::Rules(Box::new(rules.clone())),
                Err(_) => internal("rule set is unavailable"),
            },
            Request::ListAudit => match self.store.lock() {
                Ok(store) => match store.list_audit() {
                    Ok(entries) => Response::Audit(entries),
                    Err(err) => internal(&format!("audit log query failed: {err}")),
                },
                Err(_) => internal("audit log store is unavailable"),
            },
            Request::SetAppRule(rule) => firewall::set_rule(self, *rule),
            Request::DeleteAppRule { id } => firewall::delete_rule(self, &id),
            Request::SetEnforcement { enabled } => firewall::set_enforcement(self, enabled),
            Request::SetMonitoringPaused { paused } => {
                self.monitoring_paused.store(paused, Ordering::Relaxed);
                if let Ok(mut guard) = self.latest_frame.lock() {
                    if let Some(frame) = guard.as_mut() {
                        frame.monitoring_paused = paused;
                    }
                }
                Response::Ok
            }
            Request::ListServices => match crate::winapi::services_map::list_services() {
                Ok(services) => Response::Services(services),
                Err(err) => internal(&err),
            },
            Request::ListProcessModules { pid } => {
                match crate::winapi::inspect::list_process_modules(pid) {
                    Ok(mods) => Response::ProcessModules(mods),
                    Err(err) => Response::Error(IpcError::new(ErrorCode::NotFound, err)),
                }
            }
            Request::ListProcessPrivileges { pid } => {
                match crate::winapi::inspect::list_process_privileges(pid) {
                    Ok(privs) => Response::ProcessPrivileges(privs),
                    Err(err) => Response::Error(IpcError::new(ErrorCode::NotFound, err)),
                }
            }
            Request::ListProcessHandles { pid } => {
                match crate::winapi::inspect::list_process_handles(pid) {
                    Ok(handles) => Response::ProcessHandles(handles),
                    Err(err) => Response::Error(IpcError::new(ErrorCode::NotFound, err)),
                }
            }
            Request::Shutdown => {
                self.shutdown.store(true, Ordering::Relaxed);
                Response::Ok
            }
        }
    }
}

fn internal(message: &str) -> Response {
    Response::Error(IpcError::new(ErrorCode::Internal, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ipc::Request;
    use std::sync::atomic::Ordering;

    fn temp_store() -> (Store, std::path::PathBuf) {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "garud_service_test_{}_{seq}.db",
            std::process::id(),
        ));
        let store = Store::open(&path).expect("open store");
        (store, path)
    }

    #[test]
    fn enable_app_and_publisher_undo_disabled_entries_and_validate() {
        let (store, path) = temp_store();
        let shared = Shared::new(store);

        // EnableApp rejects bad names and honors passive bypass.
        let bad = shared.respond(ClientMessage::new(Request::EnableApp {
            image_name: "bad:name.dll".to_string(),
        }));
        assert!(matches!(bad.response, Response::Error(e) if e.code == ErrorCode::BadRequest));

        // DisablePublisher -> EnablePublisher round-trips cleanly using a synthetic name.
        let synth = "Garud Unit Test Synthetic Publisher 9999";
        let dis = shared.respond(ClientMessage::new(Request::DisablePublisher {
            publisher: synth.to_string(),
        }));
        assert!(matches!(dis.response, Response::Ok));
        assert!(shared
            .disabled_publishers
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.eq_ignore_ascii_case(synth)));
        let en = shared.respond(ClientMessage::new(Request::EnablePublisher {
            publisher: synth.to_string(),
        }));
        assert!(matches!(en.response, Response::Ok));
        assert!(shared.disabled_publishers.lock().unwrap().is_empty());
        assert!(shared
            .store
            .lock()
            .unwrap()
            .load_disabled_publishers()
            .unwrap()
            .is_empty());

        // Bypass refuses both EnableApp and EnablePublisher.
        shared.passive_bypass.store(true, Ordering::Relaxed);
        for req in [
            Request::EnableApp {
                image_name: "demo.exe".to_string(),
            },
            Request::EnablePublisher {
                publisher: synth.to_string(),
            },
        ] {
            let reply = shared.respond(ClientMessage::new(req));
            assert!(matches!(reply.response, Response::Error(e) if e.code == ErrorCode::Refused));
        }
        drop(shared);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unprivileged_caller_is_denied_mutating_commands_but_can_ping() {
        let (store, path) = temp_store();
        let shared = Shared::new(store);
        let user = crate::winapi::pipe::CallerIdentity::unprivileged_for_test(4321);

        let ping = shared.respond_as(ClientMessage::new(Request::Ping), &user);
        assert!(matches!(ping.response, Response::Pong { .. }));

        for req in [
            Request::KillProcess { pid: 1234 },
            Request::DisableApp {
                image_name: "demo.exe".to_string(),
            },
            Request::SetEnforcement { enabled: false },
            Request::Shutdown,
        ] {
            let reply = shared.respond_as(ClientMessage::new(req), &user);
            match reply.response {
                Response::Error(err) => {
                    assert_eq!(err.code, ErrorCode::Refused);
                    assert!(err.message.contains("Administrator"));
                }
                other => panic!("expected refused, got {other:?}"),
            }
        }
        let audits = shared.store.lock().unwrap().list_audit().unwrap();
        assert_eq!(audits.len(), 4);
        assert_eq!(audits[0].actor, "pid:4321 sid:test-user");
        drop(shared);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn kill_refuses_protected_system_process() {
        let (store, path) = temp_store();
        let shared = Shared::new(store);
        let reply = shared.respond(ClientMessage::new(Request::KillProcess { pid: 4 }));
        match reply.response {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::ProtectedProcess),
            other => panic!("expected protected refusal, got {other:?}"),
        }
        drop(shared);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bypass_refuses_control_actions() {
        let (store, path) = temp_store();
        let shared = Shared::new(store);
        shared.passive_bypass.store(true, Ordering::Relaxed);

        let pid = std::process::id();
        for request in [
            Request::KillProcess { pid },
            Request::KillTree { pid },
            Request::SuspendProcess { pid },
            Request::ResumeProcess { pid },
            Request::DisableApp {
                image_name: "demo.exe".to_string(),
            },
            Request::DisablePublisher {
                publisher: "Demo Corp".to_string(),
            },
        ] {
            let reply = shared.respond(ClientMessage::new(request));
            match reply.response {
                Response::Error(err) => assert_eq!(err.code, ErrorCode::Refused),
                other => panic!("expected bypass refusal, got {other:?}"),
            }
        }

        drop(shared);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rules_refuse_protected_process_and_bypass() {
        use core_ipc::{AppRule, FirewallMode};

        let (store, path) = temp_store();
        let shared = Shared::new(store);

        let protected = Request::SetAppRule(Box::new(AppRule {
            id: "protect".to_string(),
            app_path: r"C:\Windows\System32\csrss.exe".to_string(),
            publisher: Some("Microsoft Windows".to_string()),
            mode: FirewallMode::BlockInternet,
            blocked: Vec::new(),
            enabled: true,
            match_publisher: false,
        }));
        match shared.respond(ClientMessage::new(protected)).response {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::ProtectedProcess),
            other => panic!("expected protected refusal, got {other:?}"),
        }

        shared.passive_bypass.store(true, Ordering::Relaxed);
        let rule = Request::SetAppRule(Box::new(AppRule {
            id: "demo".to_string(),
            app_path: r"C:\Apps\demo.exe".to_string(),
            publisher: None,
            mode: FirewallMode::LanOnly,
            blocked: Vec::new(),
            enabled: true,
            match_publisher: false,
        }));
        match shared.respond(ClientMessage::new(rule)).response {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::Refused),
            other => panic!("expected bypass refusal, got {other:?}"),
        }
        match shared
            .respond(ClientMessage::new(Request::DeleteAppRule {
                id: "demo".to_string(),
            }))
            .response
        {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::Refused),
            other => panic!("expected bypass refusal, got {other:?}"),
        }
        match shared
            .respond(ClientMessage::new(Request::SetEnforcement { enabled: true }))
            .response
        {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::Refused),
            other => panic!("expected bypass refusal, got {other:?}"),
        }

        drop(shared);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn rule_round_trips_through_the_store() {
        use core_ipc::{AppRule, FirewallMode, RuleTarget};

        let (store, path) = temp_store();
        let rule = AppRule {
            id: "demo".to_string(),
            app_path: r"C:\Apps\demo.exe".to_string(),
            publisher: Some("Demo Corp".to_string()),
            mode: FirewallMode::BlockRemoteEndpoint,
            blocked: vec![
                RuleTarget::Ip("203.0.113.10".to_string()),
                RuleTarget::Domain("ads.example".to_string()),
                RuleTarget::Port(443),
            ],
            enabled: true,
            match_publisher: false,
        };
        store.save_rule(&rule).expect("save rule");
        let loaded = store.load_rules().expect("load rules");
        assert_eq!(loaded.rules, vec![rule]);
        store.delete_rule("demo").expect("delete rule");
        assert!(store.load_rules().expect("load empty").rules.is_empty());
        drop(store);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn events_and_app_insights_ipc_handlers() {
        use core_ipc::{EventKind, EventPin};

        let (store, path) = temp_store();
        let now = 1_700_000_000_000i64;
        store
            .insert_event(
                &EventPin {
                    timestamp_ms: now,
                    kind: EventKind::WebcamAccess,
                    subject: r"C:\Apps\cam.exe".to_string(),
                    detail: "camera started".to_string(),
                },
                None,
                Some("camera"),
            )
            .expect("insert event");
        let dir = std::env::temp_dir().join(format!(
            "garud_insight_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let fake_exe = dir.join("notepad.exe");
        std::fs::write(&fake_exe, b"").expect("write file");
        let kb = KnowledgeBase::create(&dir.join("knowledge.db")).expect("create kb");

        let mut shared = Shared::new(store);
        shared.knowledge = Some(kb);
        let reply = shared.respond(ClientMessage::new(Request::ListEvents {
            from_ms: now - 1000,
            to_ms: now + 1000,
        }));
        match reply.response {
            Response::Events(events) => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].kind, EventKind::WebcamAccess);
            }
            other => panic!("expected events, got {other:?}"),
        }

        let reply = shared.respond(ClientMessage::new(Request::GetAppInsights {
            path: fake_exe.to_string_lossy().into_owned(),
        }));
        match reply.response {
            Response::AppInsights(insight) => {
                let knowledge = insight.knowledge.expect("notepad KB entry");
                assert_eq!(knowledge.binary_name, "notepad.exe");
                assert!(insight.file_version.is_none());
            }
            other => panic!("expected app insights, got {other:?}"),
        }

        let reply = shared.respond(ClientMessage::new(Request::GetAppInsights {
            path: dir.join("missing.exe").to_string_lossy().into_owned(),
        }));
        match reply.response {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::NotFound),
            other => panic!("expected not found, got {other:?}"),
        }
        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn auto_rules_ipc_reload_keeps_last_good_rules() {
        let (store, path) = temp_store();
        let dir = std::env::temp_dir().join(format!(
            "garud_autorules_ipc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let rules_path = dir.join("rules.toml");
        std::fs::write(
            &rules_path,
            "[[rule]]\nid = \"good\"\nexe = \"demo.exe\"\npriority = \"high\"\n",
        )
        .expect("write rules");

        let shared = Shared::new(store);
        if let Ok(mut state) = shared.auto_rules.lock() {
            state.path = rules_path.clone();
        }
        let reply = shared.respond(ClientMessage::new(Request::ReloadAutoRules));
        assert!(matches!(reply.response, Response::Ok));
        let reply = shared.respond(ClientMessage::new(Request::GetAutoRules));
        match reply.response {
            Response::AutoRules { rules, error } => {
                assert_eq!(rules.len(), 1);
                assert_eq!(rules[0].id, "good");
                assert!(error.is_none());
            }
            other => panic!("expected auto rules, got {other:?}"),
        }

        std::fs::write(&rules_path, "[[rule]]\nid = \"bad\"\nexe = \"x.exe\"\npriority = \n")
            .expect("write bad rules");
        let reply = shared.respond(ClientMessage::new(Request::ReloadAutoRules));
        match reply.response {
            Response::Error(err) => {
                assert_eq!(err.code, ErrorCode::BadRequest);
                assert!(err.message.contains("line"), "got {}", err.message);
            }
            other => panic!("expected bad request, got {other:?}"),
        }
        let reply = shared.respond(ClientMessage::new(Request::GetAutoRules));
        match reply.response {
            Response::AutoRules { rules, error } => {
                assert_eq!(rules.len(), 1, "last good rules must stay");
                assert!(error.is_some());
            }
            other => panic!("expected auto rules, got {other:?}"),
        }
        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn etw_restart_backoff_grows_and_caps_at_30s() {
        assert_eq!(etw_restart_backoff_ms(0), 1_000);
        assert_eq!(etw_restart_backoff_ms(1), 2_000);
        assert_eq!(etw_restart_backoff_ms(2), 5_000);
        assert_eq!(etw_restart_backoff_ms(3), 10_000);
        assert_eq!(etw_restart_backoff_ms(4), 30_000);
        assert_eq!(etw_restart_backoff_ms(99), 30_000);
    }

    #[test]
    fn file_lock_ipc_requires_confirmation_and_finds_own_open_file() {
        let (store, path) = temp_store();
        let dir = std::env::temp_dir().join(format!(
            "garud_filelock_ipc_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        let locked = dir.join("locked.txt");
        std::fs::write(&locked, b"data").expect("write locked file");
        let held = std::fs::File::open(&locked).expect("open locked file");
        let shared = Shared::new(store);
        let locked_text = locked.to_string_lossy().into_owned();

        let reply = shared.respond(ClientMessage::new(Request::UnlockFile {
            path: locked_text.clone(),
            confirm: false,
            kill: false,
        }));
        match reply.response {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::Refused),
            other => panic!("expected confirmation refusal, got {other:?}"),
        }

        let reply = shared.respond(ClientMessage::new(Request::FindFileLocks {
            path: locked_text,
        }));
        match reply.response {
            Response::FileLocks(locks) => {
                assert!(
                    locks.iter().any(|lock| lock.pid == std::process::id()),
                    "own process must hold the open file: {locks:?}"
                );
            }
            other => panic!("expected file locks, got {other:?}"),
        }
        drop(held);
        drop(shared);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn snapshot_carries_live_firewall_and_bypass_flags() {
        let (store, path) = temp_store();
        let shared = Shared::new(store);
        *shared.latest_frame.lock().expect("lock frame") = Some(TelemetryFrame::default());
        shared.enforcement_enabled.store(false, Ordering::Relaxed);
        shared.passive_bypass.store(true, Ordering::Relaxed);

        match shared.respond(ClientMessage::new(Request::GetSnapshot)).response {
            Response::Snapshot(frame) => {
                assert!(!frame.enforcement_enabled);
                assert!(frame.passive_bypass);
            }
            other => panic!("expected snapshot, got {other:?}"),
        }

        drop(shared);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn process_history_filters_active_window_and_manual_pins_round_trip() {
        use core_ipc::{IntegrityLevel, ProcessRecord, SignatureStatus};

        let (store, path) = temp_store();
        let mk = |pid, start, end, exit_code, name: &str| ProcessRecord {
            pid,
            start_time_ms: start,
            parent_pid: 4,
            image_path: format!(r"C:\Apps\{name}"),
            command_line: name.to_string(),
            working_directory: String::new(),
            user: "tester".to_string(),
            session_id: 1,
            integrity: IntegrityLevel::Medium,
            signature: SignatureStatus::Verified,
            publisher: Some("Demo".to_string()),
            end_time_ms: end,
            exit_code,
        };
        store
            .insert_process_start(&mk(10, 1_000, Some(2_000), Some(0), "early.exe"))
            .expect("insert early");
        store
            .insert_process_start(&mk(20, 4_000, Some(6_000), Some(1), "window.exe"))
            .expect("insert window");
        store
            .insert_process_start(&mk(30, 5_000, None, None, "running.exe"))
            .expect("insert running");
        store
            .insert_process_start(&mk(40, 9_000, None, None, "later.exe"))
            .expect("insert later");

        let shared = Shared::new(store);
        match shared
            .respond(ClientMessage::new(Request::ListProcessHistory {
                from_ms: 4_500,
                to_ms: 7_000,
            }))
            .response
        {
            Response::Processes(rows) => {
                let pids: Vec<u32> = rows.iter().map(|r| r.pid).collect();
                assert!(pids.contains(&20) && pids.contains(&30));
                assert!(!pids.contains(&10) && !pids.contains(&40));
                let exited = rows.iter().find(|r| r.pid == 20).expect("exited row");
                assert_eq!(exited.exit_code, Some(1));
                assert_eq!(exited.end_time_ms, Some(6_000));
            }
            other => panic!("expected processes, got {other:?}"),
        }

        // Empty note rejected
        match shared
            .respond(ClientMessage::new(Request::CreateManualPin {
                timestamp_ms: 5_000,
                note: "   ".to_string(),
            }))
            .response
        {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::BadRequest),
            other => panic!("expected bad request, got {other:?}"),
        }
        // Overlong note rejected
        match shared
            .respond(ClientMessage::new(Request::CreateManualPin {
                timestamp_ms: 5_000,
                note: "x".repeat(MAX_MANUAL_PIN_NOTE_LEN + 1),
            }))
            .response
        {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::BadRequest),
            other => panic!("expected bad request, got {other:?}"),
        }
        // Create, list, delete round-trip
        assert!(matches!(
            shared
                .respond(ClientMessage::new(Request::CreateManualPin {
                    timestamp_ms: 5_000,
                    note: "Started compile".to_string(),
                }))
                .response,
            Response::Ok
        ));
        match shared
            .respond(ClientMessage::new(Request::ListEvents {
                from_ms: 4_000,
                to_ms: 6_000,
            }))
            .response
        {
            Response::Events(events) => {
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].kind, EventKind::ManualPin);
                assert_eq!(events[0].detail, "Started compile");
            }
            other => panic!("expected events, got {other:?}"),
        }
        assert!(matches!(
            shared
                .respond(ClientMessage::new(Request::DeleteManualPin {
                    timestamp_ms: 5_000,
                    note: "Started compile".to_string(),
                }))
                .response,
            Response::Ok
        ));
        match shared
            .respond(ClientMessage::new(Request::DeleteManualPin {
                timestamp_ms: 5_000,
                note: "Started compile".to_string(),
            }))
            .response
        {
            Response::Error(err) => assert_eq!(err.code, ErrorCode::NotFound),
            other => panic!("expected not found, got {other:?}"),
        }

        drop(shared);
        let _ = std::fs::remove_file(&path);
    }
}
