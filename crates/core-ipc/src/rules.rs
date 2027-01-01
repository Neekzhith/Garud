//! Firewall rule schemas.

use serde::{Deserialize, Serialize};

/// The base network mode of one app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FirewallMode {
    /// No restriction.
    AllowAll,
    /// LAN is allowed, WAN is blocked.
    BlockInternet,
    /// Only RFC1918 subnets are allowed.
    LanOnly,
    /// Block the listed IP and port targets. All other traffic follows Allow All.
    BlockRemoteEndpoint,
}

/// One extra target that a rule blocks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleTarget {
    Ip(String),
    Domain(String),
    Port(u16),
}

impl RuleTarget {
    /// Returns the stored value as text, for a UI or a log line.
    pub fn label(&self) -> String {
        match self {
            RuleTarget::Ip(value) => value.clone(),
            RuleTarget::Domain(value) => value.clone(),
            RuleTarget::Port(value) => value.to_string(),
        }
    }
}

/// The rule for one application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRule {
    /// Stable id, unique inside a `RuleSet`.
    pub id: String,
    /// Full path of the executable. A protected process is never blocked.
    pub app_path: String,
    /// Optional publisher subject used to group sibling binaries.
    pub publisher: Option<String>,
    pub mode: FirewallMode,
    /// Extra targets to block on top of `mode`.
    pub blocked: Vec<RuleTarget>,
    pub enabled: bool,
    /// When `true` and `publisher` is non-empty, applies the WFP rule to every
    /// verified Authenticode executable signed by `publisher` (skipping protected apps).
    #[serde(default)]
    pub match_publisher: bool,
}

/// The reason a rule, or a set of rules, is rejected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleValidationError {
    /// The rule id is empty.
    EmptyId { index: usize },
    /// Two rules share one id.
    DuplicateId(String),
    /// The app path is empty.
    EmptyAppPath { id: String },
    /// A port target is 0.
    ZeroPort { id: String },
    /// An IP or domain target is empty.
    EmptyTarget { id: String },
    /// An IP target is not a valid IPv4 or IPv6 address.
    InvalidIpTarget { id: String, value: String },
    /// `BlockRemoteEndpoint` is selected with no target to block.
    MissingBlockTarget { id: String },
    /// The schema version is not the one this build knows.
    UnsupportedSchemaVersion(u32),
}

impl std::fmt::Display for RuleValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RuleValidationError::EmptyId { index } => {
                write!(f, "rule at index {index} has an empty id")
            }
            RuleValidationError::DuplicateId(id) => write!(f, "rule id `{id}` is used twice"),
            RuleValidationError::EmptyAppPath { id } => {
                write!(f, "rule `{id}` has an empty app path")
            }
            RuleValidationError::ZeroPort { id } => write!(f, "rule `{id}` blocks port 0"),
            RuleValidationError::EmptyTarget { id } => {
                write!(f, "rule `{id}` has an empty IP or domain target")
            }
            RuleValidationError::InvalidIpTarget { id, value } => {
                write!(f, "rule `{id}` has an invalid IP target `{value}`")
            }
            RuleValidationError::MissingBlockTarget { id } => {
                write!(f, "rule `{id}` selects BlockRemoteEndpoint with no blocked target")
            }
            RuleValidationError::UnsupportedSchemaVersion(version) => {
                write!(f, "rule schema version {version} is not supported")
            }
        }
    }
}

impl std::error::Error for RuleValidationError {}

impl AppRule {
    /// Checks one rule on its own.
    pub fn validate(&self) -> Result<(), RuleValidationError> {
        if self.id.trim().is_empty() {
            return Err(RuleValidationError::EmptyId { index: 0 });
        }
        let has_publisher = self
            .publisher
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty());
        if self.app_path.trim().is_empty() && !(self.match_publisher && has_publisher) {
            return Err(RuleValidationError::EmptyAppPath {
                id: self.id.clone(),
            });
        }
        if self.match_publisher && !has_publisher {
            return Err(RuleValidationError::EmptyTarget {
                id: self.id.clone(),
            });
        }
        for target in &self.blocked {
            match target {
                RuleTarget::Port(0) => {
                    return Err(RuleValidationError::ZeroPort {
                        id: self.id.clone(),
                    });
                }
                RuleTarget::Ip(value) | RuleTarget::Domain(value) if value.trim().is_empty() => {
                    return Err(RuleValidationError::EmptyTarget {
                        id: self.id.clone(),
                    });
                }
                RuleTarget::Ip(value)
                    if value.trim().parse::<std::net::IpAddr>().is_err() =>
                {
                    return Err(RuleValidationError::InvalidIpTarget {
                        id: self.id.clone(),
                        value: value.clone(),
                    });
                }
                _ => {}
            }
        }
        if self.mode == FirewallMode::BlockRemoteEndpoint && self.blocked.is_empty() {
            return Err(RuleValidationError::MissingBlockTarget {
                id: self.id.clone(),
            });
        }
        Ok(())
    }
}

/// One version of the rule schema this build writes.
pub const RULE_SCHEMA_VERSION: u32 = 1;

/// All firewall rules. This is what `rules.toml` holds on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct RuleSet {
    pub schema_version: u32,
    pub rules: Vec<AppRule>,
}

impl RuleSet {
    /// A set with the current schema version and no rules.
    pub fn new_empty() -> Self {
        Self {
            schema_version: RULE_SCHEMA_VERSION,
            rules: Vec::new(),
        }
    }

    /// Checks the version, every rule, and every id.
    pub fn validate(&self) -> Result<(), RuleValidationError> {
        if self.schema_version != RULE_SCHEMA_VERSION {
            return Err(RuleValidationError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.id.trim().is_empty() {
                return Err(RuleValidationError::EmptyId { index });
            }
            if self.rules[..index].iter().any(|other| other.id == rule.id) {
                return Err(RuleValidationError::DuplicateId(rule.id.clone()));
            }
            rule.validate()?;
        }
        Ok(())
    }

    /// Adds a rule, or replaces the rule with the same id.
    pub fn upsert(&mut self, rule: AppRule) {
        match self.rules.iter_mut().find(|existing| existing.id == rule.id) {
            Some(existing) => *existing = rule,
            None => self.rules.push(rule),
        }
    }

    /// Removes one rule. Returns `true` when a rule was removed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|rule| rule.id != id);
        before != self.rules.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str) -> AppRule {
        AppRule {
            id: id.to_string(),
            app_path: r"C:\Apps\demo.exe".to_string(),
            publisher: None,
            mode: FirewallMode::LanOnly,
            blocked: vec![RuleTarget::Port(443)],
            enabled: true,
            match_publisher: false,
        }
    }

    #[test]
    fn valid_set_passes() {
        let mut set = RuleSet::new_empty();
        set.upsert(rule("a"));
        assert!(set.validate().is_ok());
    }

    #[test]
    fn duplicate_id_is_rejected() {
        let mut set = RuleSet::new_empty();
        set.upsert(rule("a"));
        set.rules.push(rule("a"));
        assert_eq!(
            set.validate(),
            Err(RuleValidationError::DuplicateId("a".to_string()))
        );
    }

    #[test]
    fn zero_port_is_rejected() {
        let mut set = RuleSet::new_empty();
        set.upsert(rule("a"));
        set.rules[0].blocked = vec![RuleTarget::Port(0)];
        assert!(set.validate().is_err());
    }

    #[test]
    fn block_remote_endpoint_needs_a_target() {
        let mut set = RuleSet::new_empty();
        let mut item = rule("a");
        item.mode = FirewallMode::BlockRemoteEndpoint;
        item.blocked.clear();
        set.upsert(item);
        assert_eq!(
            set.validate(),
            Err(RuleValidationError::MissingBlockTarget {
                id: "a".to_string()
            })
        );
    }

    #[test]
    fn invalid_ip_target_is_rejected() {
        let mut set = RuleSet::new_empty();
        let mut item = rule("a");
        item.mode = FirewallMode::BlockRemoteEndpoint;
        item.blocked = vec![RuleTarget::Ip("not-an-ip".to_string())];
        set.upsert(item);
        assert!(matches!(
            set.validate(),
            Err(RuleValidationError::InvalidIpTarget { .. })
        ));
    }

    #[test]
    fn valid_block_remote_endpoint_passes() {
        let mut set = RuleSet::new_empty();
        let mut item = rule("a");
        item.mode = FirewallMode::BlockRemoteEndpoint;
        item.blocked = vec![
            RuleTarget::Ip("203.0.113.10".to_string()),
            RuleTarget::Ip("2001:db8::1".to_string()),
            RuleTarget::Port(443),
        ];
        set.upsert(item);
        assert!(set.validate().is_ok());
    }
}
