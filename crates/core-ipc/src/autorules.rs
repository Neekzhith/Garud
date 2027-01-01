//! Smart auto-rule schema loaded from `data\rules.toml` beside the executable.
//!
//! Rules only change performance settings (priority class, core affinity,
//! EcoQoS). They never change security settings.

use serde::{Deserialize, Serialize};

/// Priority class names accepted by an auto-rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoPriority {
    Idle,
    BelowNormal,
    Normal,
    AboveNormal,
    High,
}

/// The condition that turns a rule on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoTrigger {
    /// Active at all times.
    Always,
    /// Active while the machine runs on battery.
    Battery,
    /// Active while a fullscreen game runs.
    Game,
    /// Active while a compiler (cargo.exe, cl.exe) runs.
    Compiler,
}

/// One auto-rule entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AutoRule {
    pub id: String,
    /// Executable name to match, or `*` for every process.
    pub exe: String,
    /// Optional full path matcher.
    pub path: Option<String>,
    /// Optional publisher matcher.
    pub publisher: Option<String>,
    /// Triggers that activate this rule. Empty means always.
    pub triggers: Vec<AutoTrigger>,
    pub priority: Option<AutoPriority>,
    /// Core affinity bit mask.
    pub affinity: Option<u64>,
    pub ecoqos: bool,
    /// When `true`, suppresses daemon alerts/detection events for matching apps/publishers.
    #[serde(default)]
    pub disable_detection: bool,
    pub enabled: bool,
}

impl Default for AutoRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            exe: String::new(),
            path: None,
            publisher: None,
            triggers: Vec::new(),
            priority: None,
            affinity: None,
            ecoqos: false,
            disable_detection: false,
            enabled: true,
        }
    }
}

impl AutoRule {
    /// `true` when the rule changes at least one performance or detection setting.
    pub fn has_effect(&self) -> bool {
        self.priority.is_some()
            || self.affinity.is_some()
            || self.ecoqos
            || self.disable_detection
    }

    /// Checks one rule on its own.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.trim().is_empty() {
            return Err("rule id is empty".to_string());
        }
        if self.exe.trim().is_empty() {
            return Err(format!("rule `{}` has an empty exe matcher", self.id));
        }
        if !self.has_effect() {
            return Err(format!(
                "rule `{}` sets no priority, affinity, ecoqos, or disable_detection value",
                self.id
            ));
        }
        if self.affinity == Some(0) {
            return Err(format!("rule `{}` has a zero affinity mask", self.id));
        }
        Ok(())
    }
}

/// Top level of `rules.toml`: an array of `[[rule]]` entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AutoRulesFile {
    pub rule: Vec<AutoRule>,
}

impl AutoRulesFile {
    /// Validates every rule and checks for duplicate ids.
    pub fn validate(&self) -> Result<(), String> {
        for (index, rule) in self.rule.iter().enumerate() {
            rule.validate()?;
            if self.rule[..index].iter().any(|other| other.id == rule.id) {
                return Err(format!("rule id `{}` is used twice", rule.id));
            }
        }
        Ok(())
    }
}

/// Trigger state for one evaluation pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TriggerContext {
    pub on_battery: bool,
    pub game_running: bool,
    pub compiler_running: bool,
}

/// `true` when the rule matches the executable name, path, and publisher.
pub fn rule_matches(
    rule: &AutoRule,
    exe_name: &str,
    full_path: &str,
    publisher: Option<&str>,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule.exe != "*" && !rule.exe.eq_ignore_ascii_case(exe_name) {
        return false;
    }
    if let Some(path) = &rule.path {
        if !full_path.eq_ignore_ascii_case(path) {
            return false;
        }
    }
    if let Some(wanted) = &rule.publisher {
        match publisher {
            Some(actual) if actual.eq_ignore_ascii_case(wanted) => {}
            _ => return false,
        }
    }
    true
}

/// `true` when at least one trigger of the rule is active.
pub fn rule_triggered(rule: &AutoRule, context: &TriggerContext) -> bool {
    if rule.triggers.is_empty() {
        return true;
    }
    rule.triggers.iter().any(|trigger| match trigger {
        AutoTrigger::Always => true,
        AutoTrigger::Battery => context.on_battery,
        AutoTrigger::Game => context.game_running,
        AutoTrigger::Compiler => context.compiler_running,
    })
}

/// Picks the first matching rule that is active and has an effect.
pub fn select_rule<'a>(
    rules: &'a [AutoRule],
    exe_name: &str,
    full_path: &str,
    publisher: Option<&str>,
    context: &TriggerContext,
) -> Option<&'a AutoRule> {
    rules.iter().find(|rule| {
        rule.has_effect()
            && rule_matches(rule, exe_name, full_path, publisher)
            && rule_triggered(rule, context)
    })
}

/// `true` when `exe_name` is one of the compiler processes that trigger build mode.
pub fn is_compiler_name(exe_name: &str) -> bool {
    exe_name.eq_ignore_ascii_case("cargo.exe") || exe_name.eq_ignore_ascii_case("cl.exe")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, exe: &str, triggers: Vec<AutoTrigger>) -> AutoRule {
        AutoRule {
            id: id.to_string(),
            exe: exe.to_string(),
            priority: Some(AutoPriority::BelowNormal),
            triggers,
            ..AutoRule::default()
        }
    }

    #[test]
    fn rule_evaluation_uses_name_and_triggers() {
        let rules = vec![
            rule("battery", "*", vec![AutoTrigger::Battery]),
            rule("cargo", "cargo.exe", vec![AutoTrigger::Compiler]),
            rule("always", "demo.exe", vec![]),
        ];
        let idle = TriggerContext::default();
        assert!(select_rule(&rules, "demo.exe", "", None, &idle).is_some());
        assert!(select_rule(&rules, "other.exe", "", None, &idle).is_none());

        let battery = TriggerContext {
            on_battery: true,
            ..TriggerContext::default()
        };
        assert_eq!(
            select_rule(&rules, "other.exe", "", None, &battery).map(|r| r.id.as_str()),
            Some("battery")
        );

        let compiling = TriggerContext {
            compiler_running: true,
            ..TriggerContext::default()
        };
        assert_eq!(
            select_rule(&rules, "cargo.exe", "", None, &compiling).map(|r| r.id.as_str()),
            Some("cargo")
        );
        assert_eq!(
            select_rule(&rules, "other.exe", r"C:\Windows\System32\other.exe", None, &compiling)
                .map(|r| r.id.as_str()),
            None
        );
    }

    #[test]
    fn path_publisher_and_validation_checks_work() {
        let mut item = rule("app", "demo.exe", vec![]);
        item.path = Some(r"C:\Apps\demo.exe".to_string());
        item.publisher = Some("Demo Corp".to_string());
        assert!(rule_matches(
            &item,
            "Demo.EXE",
            r"c:\apps\demo.exe",
            Some("demo corp")
        ));
        assert!(!rule_matches(&item, "demo.exe", r"C:\Other\demo.exe", None));

        let mut bad = AutoRule::default();
        bad.id = "bad".to_string();
        bad.exe = "demo.exe".to_string();
        assert!(bad.validate().is_err());
        bad.affinity = Some(0);
        bad.priority = Some(AutoPriority::High);
        assert!(bad.validate().is_err());
        bad.affinity = Some(0b101);
        assert!(bad.validate().is_ok());
        assert!(is_compiler_name("CARGO.EXE"));
        assert!(is_compiler_name("cl.exe"));
        assert!(!is_compiler_name("cargo-watch.exe"));
    }
}
