//! Per-app firewall rules: validation, WFP filter plans, and live application.
//!
//! Rules are checked against the immutable protected process allowlist and the
//! Left Shift passive bypass. A rule that is accepted is written to SQLite and
//! applied to the dynamic WFP session immediately, so it takes effect before
//! the response reaches the client.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use core_ipc::{
    is_protected_process, AppRule, ErrorCode, EventKind, EventPin, FirewallMode, IpcError,
    Response, RuleSet, RuleTarget, SignatureStatus, SocketEndpoint, SocketRecord,
};

use crate::events::record_event;
use crate::service::Shared;
use crate::winapi::wfp::{Action, Layer, RemoteMatch, WfpEngine};

/// RFC1918 subnets plus loopback, permitted for LAN-scoped modes.
/// Each entry is (network address, netmask) in text form.
pub const LAN_V4_RANGES: [(&str, &str); 4] = [
    ("10.0.0.0", "255.0.0.0"),
    ("172.16.0.0", "255.240.0.0"),
    ("192.168.0.0", "255.255.0.0"),
    ("127.0.0.0", "255.0.0.0"),
];

/// One WFP filter to install for a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FilterSpec {
    pub layer: Layer,
    pub action: Action,
    pub weight: u8,
    pub remote: RemoteMatch,
    pub label: &'static str,
}

fn v4_octets(text: &str) -> [u8; 4] {
    let ip: Ipv4Addr = text.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
    ip.octets()
}

/// Builds the WFP filter plan for one rule.
///
/// Higher weights are evaluated first by WFP. So a listed blocked target uses
/// weight 20, LAN permits use weight 10, and the catch-all WAN block uses
/// weight 5.
pub fn plan_for_rule(rule: &AppRule) -> Vec<FilterSpec> {
    let mut specs = Vec::new();
    if !rule.enabled {
        return specs;
    }

    match rule.mode {
        FirewallMode::AllowAll | FirewallMode::BlockRemoteEndpoint => {}
        FirewallMode::BlockInternet | FirewallMode::LanOnly => {
            for (addr, mask) in LAN_V4_RANGES {
                specs.push(FilterSpec {
                    layer: Layer::V4,
                    action: Action::Permit,
                    weight: 10,
                    remote: RemoteMatch::Ipv4 {
                        addr: u32::from_be_bytes(v4_octets(addr)),
                        mask: u32::from_be_bytes(v4_octets(mask)),
                    },
                    label: "lan-allow",
                });
            }
            specs.push(FilterSpec {
                layer: Layer::V6,
                action: Action::Permit,
                weight: 10,
                remote: RemoteMatch::Ipv6 {
                    addr: Ipv6Addr::LOCALHOST.octets(),
                    prefix: 128,
                },
                label: "lan-allow",
            });
            specs.push(FilterSpec {
                layer: Layer::V6,
                action: Action::Permit,
                weight: 10,
                remote: RemoteMatch::Ipv6 {
                    addr: Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0).octets(),
                    prefix: 7,
                },
                label: "lan-allow",
            });
            for layer in [Layer::V4, Layer::V6] {
                specs.push(FilterSpec {
                    layer,
                    action: Action::Block,
                    weight: 5,
                    remote: RemoteMatch::Any,
                    label: "wan-block",
                });
            }
        }
    }

    for target in &rule.blocked {
        match target {
            RuleTarget::Ip(text) => match text.trim().parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => specs.push(FilterSpec {
                    layer: Layer::V4,
                    action: Action::Block,
                    weight: 20,
                    remote: RemoteMatch::Ipv4 {
                        addr: u32::from_be_bytes(ip.octets()),
                        mask: u32::MAX,
                    },
                    label: "endpoint-block",
                }),
                Ok(IpAddr::V6(ip)) => specs.push(FilterSpec {
                    layer: Layer::V6,
                    action: Action::Block,
                    weight: 20,
                    remote: RemoteMatch::Ipv6 {
                        addr: ip.octets(),
                        prefix: 128,
                    },
                    label: "endpoint-block",
                }),
                Err(_) => {}
            },
            RuleTarget::Port(port) => {
                for layer in [Layer::V4, Layer::V6] {
                    specs.push(FilterSpec {
                        layer,
                        action: Action::Block,
                        weight: 20,
                        remote: RemoteMatch::Port(*port),
                        label: "endpoint-block",
                    });
                }
            }
            // Domains are attributed through DNS; WFP layers match addresses,
            // not names. `validate_rule` rejects domain targets before a rule
            // is ever persisted, so this branch is purely defensive: a domain
            // target never becomes a filter.
            RuleTarget::Domain(_) => {}
        }
    }

    specs
}

/// Validates one rule against bypass mode and the protected allowlist.
pub fn validate_rule(rule: &AppRule, bypass: bool) -> Result<(), IpcError> {
    if bypass {
        return Err(IpcError::new(
            ErrorCode::Refused,
            "passive bypass mode is active; firewall changes are off",
        ));
    }
    if is_protected_process(&rule.app_path) {
        return Err(IpcError::new(
            ErrorCode::ProtectedProcess,
            format!(
                "{} is on the protected process allowlist and cannot be blocked",
                rule.app_path
            ),
        ));
    }
    // Domain blocking is not implemented yet. WFP layers match addresses, not
    // names, so a domain target cannot be enforced. Refuse it here with a
    // clear error before anything is persisted or applied.
    for target in &rule.blocked {
        if matches!(target, RuleTarget::Domain(_)) {
            return Err(IpcError::new(
                ErrorCode::BadRequest,
                "domain blocking is not implemented yet; use an IP or port target",
            ));
        }
    }
    rule.validate().map_err(|err| {
        IpcError::new(
            ErrorCode::BadRequest,
            format!("rule validation failed: {err}"),
        )
    })
}

/// Live WFP state: the dynamic engine session plus ids of filters added by Garud.
pub struct Firewall {
    engine: Option<WfpEngine>,
    filter_ids: Vec<u64>,
    active: bool,
}

impl Default for Firewall {
    fn default() -> Self {
        Self::new()
    }
}

impl Firewall {
    pub fn new() -> Self {
        Self {
            engine: None,
            filter_ids: Vec::new(),
            active: false,
        }
    }

    /// `true` when at least one Garud filter is installed.
    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Removes every Garud filter added so far.
    pub fn clear(&mut self) {
        if let Some(engine) = self.engine.as_ref() {
            for id in std::mem::take(&mut self.filter_ids) {
                let _ = engine.delete_filter(id);
            }
        } else {
            self.filter_ids.clear();
        }
        self.active = false;
    }

    /// Rebuilds all filters from the current rule set.
    ///
    /// No filter is installed when enforcement is off or bypass is on. The
    /// dynamic engine session is opened lazily, only when a filter is needed.
    pub fn apply(&mut self, rules: &RuleSet, enabled: bool, bypass: bool) -> Result<(), String> {
        self.apply_with_publishers(rules, enabled, bypass, &HashMap::new())
    }

    /// Rebuilds all WFP filters, expanding `match_publisher` rules across all
    /// provided verified Authenticode executable paths (skipping protected apps).
    pub fn apply_with_publishers(
        &mut self,
        rules: &RuleSet,
        enabled: bool,
        bypass: bool,
        publisher_paths: &HashMap<String, Vec<String>>,
    ) -> Result<(), String> {
        self.clear();
        if !enabled || bypass {
            return Ok(());
        }
        let jobs: Vec<(&AppRule, Vec<String>, Vec<FilterSpec>)> = rules
            .rules
            .iter()
            .filter(|rule| rule.enabled && rule.mode != FirewallMode::AllowAll)
            .map(|rule| {
                let paths = target_paths_for_rule(rule, publisher_paths);
                (rule, paths, plan_for_rule(rule))
            })
            .filter(|(_, paths, specs)| !paths.is_empty() && !specs.is_empty())
            .collect();
        if jobs.is_empty() {
            return Ok(());
        }
        if self.engine.is_none() {
            self.engine = Some(WfpEngine::open()?);
        }
        let Some(engine) = self.engine.as_ref() else {
            return Err("WFP engine is unavailable".to_string());
        };
        for (rule, paths, specs) in jobs {
            for app_path in paths {
                for spec in &specs {
                    let display = format!("Garud: {} {}", rule.id, spec.label);
                    match engine.add_filter(
                        spec.layer,
                        spec.action,
                        spec.weight,
                        &display,
                        &app_path,
                        spec.remote,
                    ) {
                        Ok(id) => self.filter_ids.push(id),
                        Err(err) => {
                            self.clear();
                            return Err(err);
                        }
                    }
                }
            }
        }
        self.active = true;
        Ok(())
    }
}

/// Resolves target executable paths for `rule`. For publisher-wide rules,
/// returns all unique non-protected verified paths matching `rule.publisher`.
pub fn target_paths_for_rule(
    rule: &AppRule,
    publisher_paths: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    if !rule.match_publisher {
        return if rule.app_path.trim().is_empty() || is_protected_process(&rule.app_path) {
            Vec::new()
        } else {
            vec![rule.app_path.clone()]
        };
    }
    let Some(pub_name) = rule
        .publisher
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    else {
        return Vec::new();
    };
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    if !rule.app_path.trim().is_empty() && !is_protected_process(&rule.app_path) {
        if seen.insert(rule.app_path.to_ascii_lowercase()) {
            out.push(rule.app_path.clone());
        }
    }
    if let Some(matches) = publisher_paths.get(&pub_name.to_ascii_lowercase()) {
        for p in matches {
            if !p.trim().is_empty()
                && !is_protected_process(p)
                && seen.insert(p.to_ascii_lowercase())
            {
                out.push(p.clone());
            }
        }
    }
    out
}

/// Collects verified Authenticode executable paths per publisher from live
/// processes (skipping protected Windows processes).
fn collect_publisher_paths(shared: &Shared, rules: &RuleSet) -> HashMap<String, Vec<String>> {
    let wanted: HashSet<String> = rules
        .rules
        .iter()
        .filter(|r| r.enabled && r.match_publisher)
        .filter_map(|r| r.publisher.as_deref().map(|p| p.trim().to_ascii_lowercase()))
        .filter(|p| !p.is_empty())
        .collect();
    if wanted.is_empty() {
        return HashMap::new();
    }
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    for proc_info in crate::winapi::process::raw_processes() {
        let Some(path) = crate::winapi::process::image_path(proc_info.pid) else {
            continue;
        };
        if path.trim().is_empty() || is_protected_process(&path) {
            continue;
        }
        let path_key = path.to_ascii_lowercase();
        if !seen_paths.insert(path_key) {
            continue;
        }
        let sig = shared.signatures.verify(&path);
        if sig.status != SignatureStatus::Verified {
            continue;
        }
        let Some(pub_name) = sig.publisher.as_deref().map(|p| p.trim().to_ascii_lowercase()) else {
            continue;
        };
        if wanted.contains(&pub_name) {
            map.entry(pub_name).or_default().push(path);
        }
    }
    map
}

/// Applies the current rule set at startup (called once, before serving).
pub fn startup(shared: &Shared) {
    let enabled = shared.enforcement_enabled.load(Ordering::Relaxed);
    let bypass = shared.passive_bypass.load(Ordering::Relaxed);
    let rules = match shared.rules.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => {
            eprintln!("WFP firewall: rule set is unavailable after a panic");
            return;
        }
    };
    let pub_paths = collect_publisher_paths(shared, &rules);
    let result = match shared.firewall.lock() {
        Ok(mut firewall) => firewall.apply_with_publishers(&rules, enabled, bypass, &pub_paths),
        Err(_) => Err("firewall state is unavailable after a panic".to_string()),
    };
    match result {
        Ok(()) => {
            let active = shared
                .firewall
                .lock()
                .map(|firewall| firewall.is_active())
                .unwrap_or(false);
            if active {
                println!("WFP firewall session active (dynamic)");
            }
        }
        Err(err) => {
            eprintln!(
                "WFP firewall unavailable: {err} (administrator rights are required)"
            );
        }
    }
}

fn audit(shared: &Shared, action: &str, accepted: bool, detail: &str) {
    crate::controls::audit(shared, action, None, accepted, detail);
}

fn refused(shared: &Shared, action: &str, rule_id: &str, err: IpcError) -> Response {
    audit(
        shared,
        action,
        false,
        &format!("{rule_id}: {}", err.message),
    );
    Response::Error(err)
}

/// Validates, applies, and persists one rule. Replaces a rule with the same id.
pub fn set_rule(shared: &Shared, rule: AppRule) -> Response {
    let bypass = shared.passive_bypass.load(Ordering::Relaxed);
    if let Err(err) = validate_rule(&rule, bypass) {
        return refused(shared, "SetAppRule", &rule.id, err);
    }

    let mut rules_guard = match shared.rules.lock() {
        Ok(guard) => guard,
        Err(_) => return internal("rule set is unavailable"),
    };
    let mut candidate = rules_guard.clone();
    candidate.upsert(rule.clone());
    if let Err(err) = candidate.validate() {
        return refused(
            shared,
            "SetAppRule",
            &rule.id,
            IpcError::new(ErrorCode::BadRequest, err.to_string()),
        );
    }

    let enabled = shared.enforcement_enabled.load(Ordering::Relaxed);
    let pub_paths = collect_publisher_paths(shared, &candidate);
    let apply_result = match shared.firewall.lock() {
        Ok(mut firewall) => firewall.apply_with_publishers(&candidate, enabled, bypass, &pub_paths),
        Err(_) => Err("firewall state is unavailable after a panic".to_string()),
    };
    if let Err(err) = apply_result {
        return refused(
            shared,
            "SetAppRule",
            &rule.id,
            IpcError::new(ErrorCode::Internal, format!("firewall apply failed: {err}")),
        );
    }

    match shared.store.lock() {
        Ok(store) => {
            if let Err(err) = store.save_rule(&rule) {
                let _ = shared
                    .firewall
                    .lock()
                    .map(|mut firewall| firewall.apply(&rules_guard, enabled, bypass));
                return internal(&format!("cannot store rule: {err}"));
            }
        }
        Err(_) => return internal("store is unavailable after a panic"),
    }

    *rules_guard = candidate;
    if rule.enabled && rule.mode != FirewallMode::AllowAll {
        let app_label = std::path::Path::new(&rule.app_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&rule.app_path)
            .to_string();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let pin = EventPin {
            timestamp_ms: now_ms,
            kind: EventKind::FirewallBlock,
            subject: app_label.clone(),
            detail: format!("Blocking rule active ({:?}) for {app_label}", rule.mode),
        };
        record_event(shared, &pin, None, Some(&rule.id));
    }
    audit(
        shared,
        "SetAppRule",
        true,
        &format!("rule {} saved for {}", rule.id, rule.app_path),
    );
    Response::Ok
}

/// Removes one rule by id and rebuilds the WFP filters.
pub fn delete_rule(shared: &Shared, id: &str) -> Response {
    let bypass = shared.passive_bypass.load(Ordering::Relaxed);
    if bypass {
        return refused(
            shared,
            "DeleteAppRule",
            id,
            IpcError::new(
                ErrorCode::Refused,
                "passive bypass mode is active; firewall changes are off",
            ),
        );
    }

    let mut rules_guard = match shared.rules.lock() {
        Ok(guard) => guard,
        Err(_) => return internal("rule set is unavailable"),
    };
    let mut candidate = rules_guard.clone();
    if !candidate.remove(id) {
        return refused(
            shared,
            "DeleteAppRule",
            id,
            IpcError::new(ErrorCode::NotFound, format!("rule `{id}` was not found")),
        );
    }

    let enabled = shared.enforcement_enabled.load(Ordering::Relaxed);
    let pub_paths = collect_publisher_paths(shared, &candidate);
    let apply_result = match shared.firewall.lock() {
        Ok(mut firewall) => firewall.apply_with_publishers(&candidate, enabled, bypass, &pub_paths),
        Err(_) => Err("firewall state is unavailable after a panic".to_string()),
    };
    if let Err(err) = apply_result {
        return refused(
            shared,
            "DeleteAppRule",
            id,
            IpcError::new(ErrorCode::Internal, format!("firewall apply failed: {err}")),
        );
    }

    match shared.store.lock() {
        Ok(store) => {
            if let Err(err) = store.delete_rule(id) {
                let _ = shared
                    .firewall
                    .lock()
                    .map(|mut firewall| firewall.apply(&rules_guard, enabled, bypass));
                return internal(&format!("cannot delete rule: {err}"));
            }
        }
        Err(_) => return internal("store is unavailable after a panic"),
    }

    *rules_guard = candidate;
    audit(shared, "DeleteAppRule", true, &format!("rule {id} deleted"));
    Response::Ok
}

/// Turns enforcement off or on without a restart and rebuilds the filters.
pub fn set_enforcement(shared: &Shared, enabled: bool) -> Response {
    let bypass = shared.passive_bypass.load(Ordering::Relaxed);
    if bypass && enabled {
        return refused(
            shared,
            "SetEnforcement",
            "enforcement",
            IpcError::new(
                ErrorCode::Refused,
                "passive bypass mode is active; enforcement stays off",
            ),
        );
    }
    let rules = match shared.rules.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => return internal("rule set is unavailable"),
    };
    let pub_paths = collect_publisher_paths(shared, &rules);
    let apply_result = match shared.firewall.lock() {
        Ok(mut firewall) => firewall.apply_with_publishers(&rules, enabled, bypass, &pub_paths),
        Err(_) => Err("firewall state is unavailable after a panic".to_string()),
    };
    if let Err(err) = apply_result {
        return refused(
            shared,
            "SetEnforcement",
            "enforcement",
            IpcError::new(ErrorCode::Internal, format!("firewall apply failed: {err}")),
        );
    }
    shared.enforcement_enabled.store(enabled, Ordering::Relaxed);
    audit(
        shared,
        "SetEnforcement",
        true,
        if enabled {
            "firewall enforcement on"
        } else {
            "firewall enforcement off"
        },
    );
    Response::Ok
}

/// Reads live sockets and adds DNS domain attribution from the cache.
pub fn list_sockets(shared: &Shared) -> Vec<SocketRecord> {
    let raw = crate::winapi::sockets::list_raw_sockets();
    let now = crate::controls::unix_ms();
    let cache = shared.dns_cache.lock().ok();
    let mut records: Vec<SocketRecord> = raw
        .into_iter()
        .map(|socket| {
            let domain = if socket.remote_port != 0 && !socket.remote_address.is_empty() {
                cache
                    .as_ref()
                    .and_then(|cache| cache.lookup(&socket.remote_address, now))
            } else {
                None
            };
            SocketRecord {
                pid: socket.pid,
                protocol: socket.protocol,
                local: SocketEndpoint {
                    address: socket.local_address,
                    port: socket.local_port,
                },
                remote: SocketEndpoint {
                    address: socket.remote_address,
                    port: socket.remote_port,
                },
                state: socket.state,
                domain,
            }
        })
        .collect();
    records.sort_by(|a, b| {
        a.pid
            .cmp(&b.pid)
            .then(a.local.port.cmp(&b.local.port))
            .then((a.protocol as u8).cmp(&(b.protocol as u8)))
    });
    records
}

fn internal(message: &str) -> Response {
    Response::Error(IpcError::new(ErrorCode::Internal, message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_ipc::RuleTarget;

    fn rule(mode: FirewallMode, blocked: Vec<RuleTarget>) -> AppRule {
        AppRule {
            id: "r1".to_string(),
            app_path: r"C:\Apps\demo.exe".to_string(),
            publisher: None,
            mode,
            blocked,
            enabled: true,
            match_publisher: false,
        }
    }

    #[test]
    fn protected_process_rule_is_refused() {
        let mut item = rule(FirewallMode::BlockInternet, Vec::new());
        item.app_path = r"C:\Windows\System32\lsass.exe".to_string();
        let err = validate_rule(&item, false).expect_err("must refuse lsass");
        assert_eq!(err.code, ErrorCode::ProtectedProcess);

        item.app_path = r"C:\Windows\explorer.exe".to_string();
        let err = validate_rule(&item, false).expect_err("must refuse explorer");
        assert_eq!(err.code, ErrorCode::ProtectedProcess);
    }

    #[test]
    fn bypass_refuses_firewall_changes() {
        let item = rule(FirewallMode::BlockInternet, Vec::new());
        let err = validate_rule(&item, true).expect_err("must refuse in bypass");
        assert_eq!(err.code, ErrorCode::Refused);
    }

    #[test]
    fn invalid_rule_is_bad_request() {
        let mut item = rule(FirewallMode::BlockRemoteEndpoint, Vec::new());
        assert_eq!(
            validate_rule(&item, false).unwrap_err().code,
            ErrorCode::BadRequest
        );
        item.blocked = vec![RuleTarget::Ip("bad-ip".to_string())];
        assert_eq!(
            validate_rule(&item, false).unwrap_err().code,
            ErrorCode::BadRequest
        );
    }

    #[test]
    fn lan_only_plan_permits_private_ranges_then_blocks_wan() {
        let specs = plan_for_rule(&rule(FirewallMode::LanOnly, Vec::new()));
        let permits: Vec<&FilterSpec> = specs
            .iter()
            .filter(|spec| spec.action == Action::Permit)
            .collect();
        assert_eq!(permits.len(), 6);
        assert!(permits.iter().all(|spec| spec.weight == 10));
        let v4_permits: Vec<RemoteMatch> = permits
            .iter()
            .filter(|spec| spec.layer == Layer::V4)
            .map(|spec| spec.remote)
            .collect();
        assert_eq!(
            v4_permits,
            vec![
                RemoteMatch::Ipv4 {
                    addr: u32::from_be_bytes([10, 0, 0, 0]),
                    mask: 0xFF00_0000,
                },
                RemoteMatch::Ipv4 {
                    addr: u32::from_be_bytes([172, 16, 0, 0]),
                    mask: 0xFFF0_0000,
                },
                RemoteMatch::Ipv4 {
                    addr: u32::from_be_bytes([192, 168, 0, 0]),
                    mask: 0xFFFF_0000,
                },
                RemoteMatch::Ipv4 {
                    addr: u32::from_be_bytes([127, 0, 0, 0]),
                    mask: 0xFF00_0000,
                },
            ]
        );
        let blocks: Vec<&FilterSpec> = specs
            .iter()
            .filter(|spec| spec.action == Action::Block)
            .collect();
        assert_eq!(blocks.len(), 2);
        assert!(blocks.iter().all(|spec| spec.weight == 5));
        assert!(blocks.iter().all(|spec| spec.remote == RemoteMatch::Any));
    }

    #[test]
    fn block_remote_endpoint_plan_blocks_ip_and_port_only() {
        let item = rule(
            FirewallMode::BlockRemoteEndpoint,
            vec![
                RuleTarget::Ip("203.0.113.10".to_string()),
                RuleTarget::Ip("2001:db8::1".to_string()),
                RuleTarget::Port(443),
                RuleTarget::Domain("ads.example".to_string()),
            ],
        );
        let specs = plan_for_rule(&item);
        assert_eq!(specs.len(), 4);
        assert!(specs.iter().all(|spec| spec.action == Action::Block));
        assert!(specs
            .iter()
            .any(|spec| spec.layer == Layer::V4
                && spec.remote
                    == RemoteMatch::Ipv4 {
                        addr: u32::from_be_bytes([203, 0, 113, 10]),
                        mask: u32::MAX,
                    }));
        assert!(specs
            .iter()
            .any(|spec| spec.layer == Layer::V6 && spec.remote == RemoteMatch::Port(443)));
        assert!(specs
            .iter()
            .any(|spec| spec.layer == Layer::V4 && spec.remote == RemoteMatch::Port(443)));
    }

    #[test]
    fn allow_all_and_disabled_rules_have_no_filters() {
        assert!(plan_for_rule(&rule(FirewallMode::AllowAll, Vec::new())).is_empty());
        let mut disabled = rule(FirewallMode::LanOnly, Vec::new());
        disabled.enabled = false;
        assert!(plan_for_rule(&disabled).is_empty());
    }

    #[test]
    fn publisher_rule_expands_to_verified_non_protected_paths() {
        let mut r = rule(FirewallMode::BlockInternet, Vec::new());
        r.app_path = String::new();
        r.publisher = Some("Acme Corp".to_string());
        r.match_publisher = true;

        let mut pub_paths = HashMap::new();
        pub_paths.insert(
            "acme corp".to_string(),
            vec![
                r"C:\Apps\Acme\tool1.exe".to_string(),
                r"C:\Apps\Acme\TOOL1.EXE".to_string(),
                r"C:\Windows\System32\svchost.exe".to_string(),
                r"C:\Apps\Acme\tool2.exe".to_string(),
            ],
        );

        let targets = target_paths_for_rule(&r, &pub_paths);
        assert_eq!(
            targets,
            vec![
                r"C:\Apps\Acme\tool1.exe".to_string(),
                r"C:\Apps\Acme\tool2.exe".to_string(),
            ]
        );
    }
}
