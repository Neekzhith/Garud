//! Lightweight, opt-in GitHub pre-release update check.
//!
//! Uses only inbox signed Windows `curl.exe` (`System32\curl.exe`) over HTTPS
//! on a background thread, sending zero telemetry or machine data. Never runs
//! automatically unless the user explicitly opted in (via the installer page
//! or `Customize -> Updates`) or clicked "Check for updates" manually.

use std::cmp::Ordering;
use std::path::Path;
use std::sync::mpsc::{self, Receiver};
use std::thread;

pub const RELEASES_API_URL: &str =
    "https://api.github.com/repos/Neekzhith/Garud/releases?per_page=10";
pub const RELEASES_PAGE_URL: &str = "https://github.com/Neekzhith/Garud/releases";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub tag: String,
    pub html_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpdateAvailable(ReleaseInfo),
    UpToDate,
    Error(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SemVer {
    major: u32,
    minor: u32,
    patch: u32,
    /// `None` for stable release; `Some((label, num))` for pre-release (e.g. `("beta", 1)`).
    pre: Option<(String, u32)>,
}

fn parse_semver(tag: &str) -> Option<SemVer> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    let (core, pre_str) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let pre = pre_str.and_then(|p| {
        let mut iter = p.split('.');
        let label = iter.next()?.to_ascii_lowercase();
        let num = iter
            .next()
            .and_then(|n| n.parse::<u32>().ok())
            .unwrap_or(0);
        Some((label, num))
    });
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

fn compare_semver(a: &SemVer, b: &SemVer) -> Ordering {
    (a.major, a.minor, a.patch)
        .cmp(&(b.major, b.minor, b.patch))
        .then_with(|| match (&a.pre, &b.pre) {
            (None, None) => Ordering::Equal,
            (None, Some(_)) => Ordering::Greater, // stable > pre-release
            (Some(_), None) => Ordering::Less,
            (Some((la, na)), Some((lb, nb))) => la.cmp(lb).then(na.cmp(nb)),
        })
}

/// Reads an optional `updates=1` / `updates=0` default written by the Windows
/// installer into `<exe_dir>\installed.marker`.
pub fn installer_update_default() -> Option<bool> {
    let exe = std::env::current_exe().ok()?;
    let marker = exe.parent()?.join(core_ipc::INSTALLED_MARKER);
    parse_marker_updates(&std::fs::read_to_string(marker).ok()?)
}

fn parse_marker_updates(content: &str) -> Option<bool> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("updates=") {
            return match val.trim() {
                "1" | "true" => Some(true),
                "0" | "false" => Some(false),
                _ => None,
            };
        }
    }
    None
}

/// Tiny JSON string field extractor (handles escaped quotes/slashes).
fn extract_json_string(obj: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

fn extract_json_bool(obj: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{key}\"");
    let pos = obj.find(&needle)?;
    let rest = obj[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// Splits a top-level JSON array of release objects into object slices.
/// Note: only inspects top-level depth 1->2 so nested `assets`/`author` objects
/// don't break `tag_name`, `draft`, or `html_url` lookups.
fn top_level_object_fields(json: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut in_string = false;
    let mut escape = false;
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in json.chars() {
        if escape {
            if depth == 1 {
                cur.push(ch);
            }
            escape = false;
            continue;
        }
        if ch == '\\' && in_string {
            if depth == 1 {
                cur.push(ch);
            }
            escape = true;
            continue;
        }
        if ch == '"' {
            in_string = !in_string;
            if depth == 1 {
                cur.push(ch);
            }
            continue;
        }
        if in_string {
            if depth == 1 {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '{' => {
                depth += 1;
                if depth == 1 {
                    cur.clear();
                    cur.push('{');
                }
            }
            '}' => {
                if depth == 1 {
                    cur.push('}');
                    results.push(std::mem::take(&mut cur));
                }
                depth -= 1;
            }
            _ => {
                if depth == 1 {
                    cur.push(ch);
                }
            }
        }
    }
    results
}

/// Parses GitHub's `/releases` array, skipping drafts and comparing tags
/// against `current_version` (handles pre-releases such as `0.1.0-beta.2`).
pub fn parse_latest_release_json(json: &str, current_version: &str) -> Option<ReleaseInfo> {
    let current = parse_semver(current_version)?;
    let mut best: Option<(SemVer, ReleaseInfo)> = None;

    for obj in top_level_object_fields(json) {
        if extract_json_bool(&obj, "draft").unwrap_or(false) {
            continue;
        }
        let Some(tag) = extract_json_string(&obj, "tag_name") else {
            continue;
        };
        let Some(ver) = parse_semver(&tag) else {
            continue;
        };
        if compare_semver(&ver, &current) != Ordering::Greater {
            continue;
        }
        let url = extract_json_string(&obj, "html_url")
            .unwrap_or_else(|| RELEASES_PAGE_URL.to_string());
        if best
            .as_ref()
            .is_none_or(|(best_ver, _)| compare_semver(&ver, best_ver) == Ordering::Greater)
        {
            best = Some((
                ver,
                ReleaseInfo {
                    tag,
                    html_url: url,
                },
            ));
        }
    }

    best.map(|(_, info)| info)
}

fn system_curl_path() -> String {
    if let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let candidate = Path::new(&root).join("System32").join("curl.exe");
        if candidate.is_file() {
            return candidate.to_string_lossy().to_string();
        }
    }
    "curl.exe".to_string()
}

/// Spawns a non-blocking HTTPS check via inbox `System32\curl.exe`.
pub fn check_for_updates_async(ctx: egui::Context) -> Receiver<UpdateCheckOutcome> {
    let (tx, rx) = mpsc::channel();
    let _ = thread::Builder::new()
        .name("garud-update-check".into())
        .spawn(move || {
            let mut cmd = std::process::Command::new(system_curl_path());
            cmd.args([
                "-fsSL",
                "--max-time",
                "8",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "User-Agent: Garud-Desktop",
                RELEASES_API_URL,
            ]);
            #[cfg(target_os = "windows")]
            {
                use std::os::windows::process::CommandExt;
                // CREATE_NO_WINDOW prevents flashing a console window from the GUI app.
                cmd.creation_flags(0x0800_0000);
            }
            let outcome = match cmd.output() {
                Ok(out) if out.status.success() => {
                    let body = String::from_utf8_lossy(&out.stdout);
                    match parse_latest_release_json(&body, env!("CARGO_PKG_VERSION")) {
                        Some(info) => UpdateCheckOutcome::UpdateAvailable(info),
                        None => UpdateCheckOutcome::UpToDate,
                    }
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    UpdateCheckOutcome::Error(if err.is_empty() {
                        format!("GitHub returned exit code {}", out.status)
                    } else {
                        err
                    })
                }
                Err(err) => UpdateCheckOutcome::Error(format!("Could not run curl.exe: {err}")),
            };
            let _ = tx.send(outcome);
            ctx.request_repaint();
        });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_orders_prereleases_before_stable() {
        let b1 = parse_semver("v0.1.0-beta.1").unwrap();
        let b2 = parse_semver("v0.1.0-beta.2").unwrap();
        let stable = parse_semver("v0.1.0").unwrap();
        let minor = parse_semver("v0.2.0-beta.1").unwrap();

        assert_eq!(compare_semver(&b2, &b1), Ordering::Greater);
        assert_eq!(compare_semver(&stable, &b2), Ordering::Greater);
        assert_eq!(compare_semver(&minor, &stable), Ordering::Greater);
        assert_eq!(compare_semver(&b1, &b1), Ordering::Equal);
    }

    #[test]
    fn parse_latest_release_skips_drafts_and_nested_tags() {
        let sample = r#"[
            {"draft": true, "tag_name": "v9.9.9", "html_url": "https://example/draft"},
            {"draft": false, "tag_name": "v0.1.0-beta.2", "author": {"tag_name": "v8.0.0"}, "html_url": "https://github.com/Neekzhith/Garud/releases/tag/v0.1.0-beta.2"},
            {"draft": false, "tag_name": "v0.1.0-beta.1", "html_url": "https://github.com/Neekzhith/Garud/releases/tag/v0.1.0-beta.1"}
        ]"#;
        let found = parse_latest_release_json(sample, "0.1.0-beta.1").expect("should find beta.2");
        assert_eq!(found.tag, "v0.1.0-beta.2");
        assert!(parse_latest_release_json(sample, "0.1.0-beta.2").is_none());
        assert_eq!(parse_marker_updates("installed=1\nupdates=1\n"), Some(true));
        assert_eq!(parse_marker_updates("installed=1\nupdates=0\n"), Some(false));
        assert_eq!(parse_marker_updates("installed=1\n"), None);
    }
}
