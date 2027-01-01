//! Garud terminal companion.
//!
//! The CLI reads the daemon only over the Named Pipe `\\.\pipe\garud_ipc`.
//! It never opens the database and contains no hardcoded drive or install
//! paths: the sibling `garud-daemon.exe` and the portable data folder are
//! resolved from the running executable.

#![forbid(unsafe_code)]

mod client;
mod format;
mod mcp;

use std::collections::HashSet;
use std::io::Write as _;
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use core_ipc::{
    data_dir, AppRule, FirewallMode, HistoryResolution, Request, Response, RuleTarget,
    PIPE_NAME, PROTOCOL_VERSION, SERVICE_NAME,
};

use crate::client::{response_kind, CliError, PipeClient};

fn usage() -> String {
    format!(
        "\
garud - Garud terminal companion (protocol {PROTOCOL_VERSION}, pipe {PIPE_NAME}, service {SERVICE_NAME})

usage:
  garud status                                   daemon reachability, protocol, pipe, data folder
  garud snapshot                                 one sample of every lane, GPU adapters, process count
  garud top [--interval-ms N] [--once]           live process resource table
  garud processes [--verbose]                    forensic process table
  garud samples [--sort-pid]                     per-process resource samples
  garud execsnoop [--interval-ms N] [--once]     stream new process launches
  garud history [--seconds N | --minutes N] [--from-ms X --to-ms Y] [--resolution second|10s|minute]
  garud events [--seconds N | --minutes N] [--from-ms X --to-ms Y]
  garud sockets                                  live TCP/UDP sockets with domain attribution
  garud rules                                    firewall rule set
  garud rule-set <id> <app-path> <mode> [targets...] [--publisher NAME] [--disabled]
                                                 modes: allow-all, block-internet, lan-only, block-remote-endpoint
                                                 targets: IP, port:<n>
  garud rule-delete <id>                         remove one firewall rule
  garud enforce <on|off>                         turn firewall enforcement on or off
  garud autorules [--reload]                     smart auto-rules
  garud audit                                    recent audit log
  garud insights <path>                          offline PE version info + knowledge base
  garud locks <path>                             processes holding handles to a path
  garud unlock <path> --confirm [--kill]         release file handles after confirmation
  garud kill <pid>                               kill one process
  garud kill-tree <pid>                          kill a process tree (alias: tree)
  garud suspend <pid>                            suspend one process
  garud resume <pid>                             resume one process
  garud disable-app <image-name>                 disable an app by executable name
  garud disable-publisher <publisher>            disable every app signed by a publisher
  garud mcp                                      read-only MCP server on stdio
  garud help | --help | -h                       show this help
  garud version | --version                      show the version
"
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    match run(command, rest) {
        Ok(code) => code,
        Err(CliError::Usage(message)) => {
            eprintln!("{message}\n");
            eprint!("{}", usage());
            ExitCode::FAILURE
        }
        Err(err) => {
            err.report();
            ExitCode::FAILURE
        }
    }
}

fn run(command: &str, args: &[String]) -> Result<ExitCode, CliError> {
    match command {
        "help" | "--help" | "-h" | "" => {
            print!("{}", usage());
            Ok(ExitCode::SUCCESS)
        }
        "version" | "--version" | "-V" => {
            println!("garud {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        "status" => cmd_status(),
        "snapshot" | "live" => cmd_snapshot(),
        "top" => cmd_top(args),
        "processes" | "procs" => cmd_processes(args),
        "samples" | "process-samples" => cmd_samples(args),
        "execsnoop" => cmd_execsnoop(args),
        "history" => cmd_history(args),
        "events" => cmd_events(args),
        "sockets" => cmd_sockets(),
        "rules" => cmd_rules(),
        "rule-set" => cmd_rule_set(args),
        "rule-delete" => cmd_rule_delete(args),
        "enforce" => cmd_enforce(args),
        "autorules" | "auto-rules" => cmd_autorules(args),
        "audit" => cmd_audit(),
        "insights" => cmd_insights(args),
        "locks" => cmd_locks(args),
        "unlock" => cmd_unlock(args),
        "kill" => cmd_kill(args),
        "kill-tree" | "tree" => cmd_kill_tree(args),
        "suspend" => cmd_suspend(args),
        "resume" => cmd_resume(args),
        "disable-app" => cmd_disable_app(args),
        "disable-publisher" => cmd_disable_publisher(args),
        "mcp" => {
            if !args.is_empty() {
                return Err(CliError::Usage(
                    "mcp takes no arguments; it speaks JSON-RPC on stdin/stdout".to_string(),
                ));
            }
            mcp::run().map(|()| ExitCode::SUCCESS)
        }
        other => Err(CliError::Usage(format!("unknown command `{other}`"))),
    }
}

fn expect(response: Response, expected: &str) -> Result<Response, CliError> {
    if response_kind(&response) == expected {
        Ok(response)
    } else {
        Err(CliError::Unexpected(format!(
            "expected {expected}, got {}",
            response_kind(&response)
        )))
    }
}

fn print_action(response: Response, ok_message: &str) -> Result<(), CliError> {
    match response {
        Response::Ok => {
            println!("{ok_message}");
            Ok(())
        }
        Response::Partial(refused) => {
            println!("{ok_message} (partial)");
            for target in refused {
                println!("  refused: {target}");
            }
            Ok(())
        }
        other => Err(CliError::Unexpected(format!(
            "expected Ok, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_status() -> Result<ExitCode, CliError> {
    println!("protocol version: {PROTOCOL_VERSION}");
    println!("pipe: {PIPE_NAME}");
    println!("service: {SERVICE_NAME}");
    match data_dir() {
        Ok(dir) => println!("data folder: {}", dir.display()),
        Err(err) => println!("data folder: unavailable ({err})"),
    }
    let mut client = PipeClient::new();
    match client.send(Request::Ping) {
        Ok(response) => match expect(response, "Pong")? {
            Response::Pong { protocol_version } => {
                if protocol_version == PROTOCOL_VERSION {
                    println!("daemon: running (protocol {protocol_version})");
                } else {
                    println!(
                        "daemon: protocol mismatch (daemon {protocol_version}, client {PROTOCOL_VERSION})"
                    );
                }
            }
            other => {
                return Err(CliError::Unexpected(format!(
                    "expected Pong, got {}",
                    response_kind(&other)
                )));
            }
        },
        Err(CliError::Offline(message)) => {
            println!("daemon: not running ({message})");
            println!("start: {}", client::daemon_start_command());
        }
        Err(CliError::AccessDenied(message)) => {
            println!("daemon: access denied ({message})");
            println!(
                "check that the daemon and CLI run under the same account in the same portable folder"
            );
        }
        Err(CliError::Ipc(err)) => {
            println!("daemon: error ({err})");
        }
        Err(err) => return Err(err),
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_snapshot() -> Result<ExitCode, CliError> {
    let mut client = PipeClient::new();
    let response = expect(client.send(Request::GetSnapshot)?, "Snapshot")?;
    match response {
        Response::Snapshot(frame) => {
            print!("{}", format::snapshot_text(&frame));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected Snapshot, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_processes(args: &[String]) -> Result<ExitCode, CliError> {
    let mut verbose = false;
    for arg in args {
        match arg.as_str() {
            "--verbose" | "-v" => verbose = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown processes option `{other}`"
                )));
            }
        }
    }
    let mut client = PipeClient::new();
    let response = expect(client.send(Request::ListProcesses)?, "Processes")?;
    match response {
        Response::Processes(records) => {
            print!("{}", format::processes_text(&records, verbose));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected Processes, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_samples(args: &[String]) -> Result<ExitCode, CliError> {
    let mut sort_by_cpu = true;
    for arg in args {
        match arg.as_str() {
            "--sort-pid" => sort_by_cpu = false,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown samples option `{other}`"
                )));
            }
        }
    }
    let mut client = PipeClient::new();
    let response = expect(
        client.send(Request::ListProcessSamples)?,
        "ProcessSamples",
    )?;
    match response {
        Response::ProcessSamples(samples) => {
            print!("{}", format::process_samples_text(&samples, sort_by_cpu));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected ProcessSamples, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_sockets() -> Result<ExitCode, CliError> {
    let mut client = PipeClient::new();
    let response = expect(client.send(Request::ListSockets)?, "Sockets")?;
    match response {
        Response::Sockets(sockets) => {
            print!("{}", format::sockets_text(&sockets));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected Sockets, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_rules() -> Result<ExitCode, CliError> {
    let mut client = PipeClient::new();
    let response = expect(client.send(Request::ListRules)?, "Rules")?;
    match response {
        Response::Rules(rules) => {
            print!("{}", format::rules_text(&rules));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected Rules, got {}",
            response_kind(&other)
        ))),
    }
}

fn parse_i64_value(value: Option<&String>, flag: &str) -> Result<i64, CliError> {
    let Some(text) = value else {
        return Err(CliError::Usage(format!("{flag} needs a value")));
    };
    text.parse::<i64>()
        .map_err(|_| CliError::Usage(format!("invalid value for {flag}: `{text}`")))
}

fn parse_time_range(
    args: &[String],
    default_seconds: i64,
) -> Result<(i64, i64), CliError> {
    let mut from_ms = None;
    let mut to_ms = None;
    let mut span_seconds = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--from-ms" => {
                index += 1;
                from_ms = Some(parse_i64_value(args.get(index), "--from-ms")?);
            }
            "--to-ms" => {
                index += 1;
                to_ms = Some(parse_i64_value(args.get(index), "--to-ms")?);
            }
            "--seconds" => {
                index += 1;
                span_seconds = Some(parse_i64_value(args.get(index), "--seconds")?);
            }
            "--minutes" => {
                index += 1;
                let minutes = parse_i64_value(args.get(index), "--minutes")?;
                span_seconds = Some(
                    minutes
                        .checked_mul(60)
                        .ok_or_else(|| CliError::Usage("--minutes is too large".to_string()))?,
                );
            }
            other => {
                return Err(CliError::Usage(format!("unknown time option `{other}`")));
            }
        }
        index += 1;
    }
    let end = to_ms.unwrap_or_else(format::now_ms);
    if let Some(start) = from_ms {
        if end < start {
            return Err(CliError::Usage(
                "--to-ms is before --from-ms".to_string(),
            ));
        }
        return Ok((start, end));
    }
    let seconds = span_seconds.unwrap_or(default_seconds);
    if seconds <= 0 {
        return Err(CliError::Usage(
            "--seconds and --minutes must be positive".to_string(),
        ));
    }
    let start = end.saturating_sub(seconds.saturating_mul(1000));
    Ok((start, end))
}

fn parse_resolution(text: &str) -> Result<HistoryResolution, CliError> {
    match text.to_ascii_lowercase().as_str() {
        "second" | "1s" | "raw" => Ok(HistoryResolution::Second),
        "10s" | "ten" | "ten_seconds" | "tenseconds" => Ok(HistoryResolution::TenSeconds),
        "minute" | "1m" | "min" => Ok(HistoryResolution::Minute),
        _ => Err(CliError::Usage(format!(
            "invalid resolution `{text}`; use second, 10s, or minute"
        ))),
    }
}

fn cmd_history(args: &[String]) -> Result<ExitCode, CliError> {
    let mut resolution = HistoryResolution::Second;
    let mut range_args = Vec::new();
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--resolution" {
            index += 1;
            let Some(text) = args.get(index) else {
                return Err(CliError::Usage("--resolution needs a value".to_string()));
            };
            resolution = parse_resolution(text)?;
        } else {
            range_args.push(args[index].clone());
        }
        index += 1;
    }
    let (from_ms, to_ms) = parse_time_range(&range_args, 300)?;
    let mut client = PipeClient::new();
    let response = expect(
        client.send(Request::GetHistory {
            from_ms,
            to_ms,
            resolution,
        })?,
        "History",
    )?;
    match response {
        Response::History(frames) => {
            print!("{}", format::history_text(&frames));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected History, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_events(args: &[String]) -> Result<ExitCode, CliError> {
    let (from_ms, to_ms) = parse_time_range(args, 86_400)?;
    let mut client = PipeClient::new();
    let response = expect(
        client.send(Request::ListEvents { from_ms, to_ms })?,
        "Events",
    )?;
    match response {
        Response::Events(events) => {
            print!("{}", format::events_text(&events));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected Events, got {}",
            response_kind(&other)
        ))),
    }
}

fn parse_mode(text: &str) -> Result<FirewallMode, CliError> {
    let normalized = text.to_ascii_lowercase().replace('_', "-");
    match normalized.as_str() {
        "allow-all" | "allowall" => Ok(FirewallMode::AllowAll),
        "block-internet" | "blockinternet" => Ok(FirewallMode::BlockInternet),
        "lan-only" | "lanonly" => Ok(FirewallMode::LanOnly),
        "block-remote-endpoint" | "blockremoteendpoint" | "block-specific" | "blockspecific" => {
            Ok(FirewallMode::BlockRemoteEndpoint)
        }
        _ => Err(CliError::Usage(format!(
            "invalid firewall mode `{text}`; use allow-all, block-internet, lan-only, or block-remote-endpoint"
        ))),
    }
}

fn parse_target(text: &str) -> Result<RuleTarget, CliError> {
    if let Some(port_text) = text
        .strip_prefix("port:")
        .or_else(|| text.strip_prefix("p:"))
    {
        let port = port_text
            .parse::<u16>()
            .map_err(|_| CliError::Usage(format!("invalid port target `{text}`")))?;
        return Ok(RuleTarget::Port(port));
    }
    if text.parse::<std::net::IpAddr>().is_ok() {
        Ok(RuleTarget::Ip(text.to_string()))
    } else {
        Err(CliError::Usage(format!(
            "domain targets are not implemented yet; use an IP address or port:<n> (got `{text}`)"
        )))
    }
}

fn cmd_rule_set(args: &[String]) -> Result<ExitCode, CliError> {
    let mut positional = Vec::new();
    let mut publisher = None;
    let mut disabled = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--publisher" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err(CliError::Usage(
                        "--publisher needs a value".to_string(),
                    ));
                };
                publisher = Some(value.clone());
            }
            "--disabled" => disabled = true,
            other if other.starts_with("--") => {
                return Err(CliError::Usage(format!(
                    "unknown rule-set option `{other}`"
                )));
            }
            other => positional.push(other.to_string()),
        }
        index += 1;
    }
    if positional.len() < 3 {
        return Err(CliError::Usage(
            "usage: garud rule-set <id> <app-path> <mode> [targets...] [--publisher NAME] [--disabled]"
                .to_string(),
        ));
    }
    let id = positional[0].clone();
    let app_path = positional[1].clone();
    let mode = parse_mode(&positional[2])?;
    let blocked = positional[3..]
        .iter()
        .map(|target| parse_target(target))
        .collect::<Result<Vec<_>, _>>()?;
    let rule = AppRule {
        id: id.clone(),
        app_path,
        publisher,
        mode,
        blocked,
        enabled: !disabled,
        match_publisher: false,
    };
    rule.validate()
        .map_err(|err| CliError::Usage(format!("invalid rule: {err}")))?;
    let mut client = PipeClient::new();
    let response = client.send(Request::SetAppRule(Box::new(rule)))?;
    print_action(response, &format!("Firewall rule `{id}` saved"))?;
    let listed = expect(client.send(Request::ListRules)?, "Rules")?;
    match listed {
        Response::Rules(rules) => {
            print!("{}", format::rules_text(&rules));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected Rules, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_rule_delete(args: &[String]) -> Result<ExitCode, CliError> {
    if args.len() != 1 {
        return Err(CliError::Usage(
            "usage: garud rule-delete <id>".to_string(),
        ));
    }
    let id = args[0].clone();
    let mut client = PipeClient::new();
    let response = client.send(Request::DeleteAppRule { id: id.clone() })?;
    print_action(response, &format!("Firewall rule `{id}` removed"))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_enforce(args: &[String]) -> Result<ExitCode, CliError> {
    if args.len() != 1 {
        return Err(CliError::Usage("usage: garud enforce <on|off>".to_string()));
    }
    let enabled = match args[0].to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "enable" | "enabled" => true,
        "off" | "false" | "0" | "disable" | "disabled" => false,
        other => {
            return Err(CliError::Usage(format!(
                "invalid enforcement value `{other}`; use on or off"
            )));
        }
    };
    let mut client = PipeClient::new();
    let response = client.send(Request::SetEnforcement { enabled })?;
    print_action(
        response,
        if enabled {
            "Firewall enforcement enabled"
        } else {
            "Firewall enforcement disabled"
        },
    )?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_autorules(args: &[String]) -> Result<ExitCode, CliError> {
    let mut reload = false;
    for arg in args {
        match arg.as_str() {
            "--reload" => reload = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown autorules option `{other}`"
                )));
            }
        }
    }
    let mut client = PipeClient::new();
    if reload {
        let response = client.send(Request::ReloadAutoRules)?;
        print_action(response, "Auto-rules reloaded")?;
    }
    let response = expect(client.send(Request::GetAutoRules)?, "AutoRules")?;
    match response {
        Response::AutoRules { rules, error } => {
            print!("{}", format::auto_rules_text(&rules, error.as_deref()));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected AutoRules, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_audit() -> Result<ExitCode, CliError> {
    let mut client = PipeClient::new();
    let response = expect(client.send(Request::ListAudit)?, "Audit")?;
    match response {
        Response::Audit(entries) => {
            print!("{}", format::audit_text(&entries));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected Audit, got {}",
            response_kind(&other)
        ))),
    }
}

fn path_argument(args: &[String], command: &str) -> Result<String, CliError> {
    if args.is_empty() {
        return Err(CliError::Usage(format!(
            "usage: garud {command} <path>"
        )));
    }
    Ok(args.join(" "))
}

fn cmd_insights(args: &[String]) -> Result<ExitCode, CliError> {
    let path = path_argument(args, "insights")?;
    let mut client = PipeClient::new();
    let response = expect(
        client.send(Request::GetAppInsights { path })?,
        "AppInsights",
    )?;
    match response {
        Response::AppInsights(insight) => {
            print!("{}", format::insight_text(&insight));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected AppInsights, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_locks(args: &[String]) -> Result<ExitCode, CliError> {
    let path = path_argument(args, "locks")?;
    let mut client = PipeClient::new();
    let response = expect(
        client.send(Request::FindFileLocks { path: path.clone() })?,
        "FileLocks",
    )?;
    match response {
        Response::FileLocks(locks) => {
            print!("{}", format::file_locks_text(&path, &locks));
            Ok(ExitCode::SUCCESS)
        }
        other => Err(CliError::Unexpected(format!(
            "expected FileLocks, got {}",
            response_kind(&other)
        ))),
    }
}

fn cmd_unlock(args: &[String]) -> Result<ExitCode, CliError> {
    let mut confirm = false;
    let mut kill = false;
    let mut path_parts = Vec::new();
    for arg in args {
        match arg.as_str() {
            "--confirm" => confirm = true,
            "--kill" => kill = true,
            other if other.starts_with("--") => {
                return Err(CliError::Usage(format!("unknown unlock option `{other}`")));
            }
            other => path_parts.push(other.to_string()),
        }
    }
    if path_parts.is_empty() {
        return Err(CliError::Usage(
            "usage: garud unlock <path> --confirm [--kill]".to_string(),
        ));
    }
    if !confirm {
        return Err(CliError::Usage(
            "unlock requires --confirm; nothing was changed".to_string(),
        ));
    }
    let path = path_parts.join(" ");
    let mut client = PipeClient::new();
    let response = client.send(Request::UnlockFile {
        path,
        confirm: true,
        kill,
    })?;
    print_action(
        response,
        if kill {
            "File handles released (locking processes terminated)"
        } else {
            "File handles released"
        },
    )?;
    Ok(ExitCode::SUCCESS)
}

fn parse_pid(args: &[String], command: &str) -> Result<u32, CliError> {
    if args.len() != 1 {
        return Err(CliError::Usage(format!("usage: garud {command} <pid>")));
    }
    args[0]
        .parse::<u32>()
        .map_err(|_| CliError::Usage(format!("invalid pid `{}`", args[0])))
}

fn cmd_kill(args: &[String]) -> Result<ExitCode, CliError> {
    let pid = parse_pid(args, "kill")?;
    let mut client = PipeClient::new();
    let response = client.send(Request::KillProcess { pid })?;
    print_action(response, &format!("Killed PID {pid}"))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_kill_tree(args: &[String]) -> Result<ExitCode, CliError> {
    let pid = parse_pid(args, "kill-tree")?;
    let mut client = PipeClient::new();
    let response = client.send(Request::KillTree { pid })?;
    print_action(response, &format!("Killed process tree for PID {pid}"))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_suspend(args: &[String]) -> Result<ExitCode, CliError> {
    let pid = parse_pid(args, "suspend")?;
    let mut client = PipeClient::new();
    let response = client.send(Request::SuspendProcess { pid })?;
    print_action(response, &format!("Suspended PID {pid}"))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_resume(args: &[String]) -> Result<ExitCode, CliError> {
    let pid = parse_pid(args, "resume")?;
    let mut client = PipeClient::new();
    let response = client.send(Request::ResumeProcess { pid })?;
    print_action(response, &format!("Resumed PID {pid}"))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_disable_app(args: &[String]) -> Result<ExitCode, CliError> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "usage: garud disable-app <image-name>".to_string(),
        ));
    }
    let image_name = args.join(" ");
    let mut client = PipeClient::new();
    let response = client.send(Request::DisableApp {
        image_name: image_name.clone(),
    })?;
    print_action(response, &format!("Disabled app {image_name}"))?;
    Ok(ExitCode::SUCCESS)
}

fn cmd_disable_publisher(args: &[String]) -> Result<ExitCode, CliError> {
    if args.is_empty() {
        return Err(CliError::Usage(
            "usage: garud disable-publisher <publisher>".to_string(),
        ));
    }
    let publisher = args.join(" ");
    let mut client = PipeClient::new();
    let response = client.send(Request::DisablePublisher {
        publisher: publisher.clone(),
    })?;
    print_action(response, &format!("Disabled publisher {publisher}"))?;
    Ok(ExitCode::SUCCESS)
}

fn parse_interval(args: &[String], allow_once: bool) -> Result<(u64, bool), CliError> {
    let mut interval_ms = 1000u64;
    let mut once = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--interval-ms" => {
                index += 1;
                let Some(text) = args.get(index) else {
                    return Err(CliError::Usage("--interval-ms needs a value".to_string()));
                };
                interval_ms = text
                    .parse::<u64>()
                    .map_err(|_| CliError::Usage(format!("invalid interval `{text}`")))?;
                if interval_ms < 100 {
                    return Err(CliError::Usage(
                        "--interval-ms must be at least 100".to_string(),
                    ));
                }
            }
            "--once" if allow_once => once = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unknown live-view option `{other}`"
                )));
            }
        }
        index += 1;
    }
    Ok((interval_ms, once))
}

fn cmd_top(args: &[String]) -> Result<ExitCode, CliError> {
    let (interval_ms, once) = parse_interval(args, true)?;
    let mut client = PipeClient::new();
    loop {
        let response = expect(
            client.send(Request::ListProcessSamples)?,
            "ProcessSamples",
        )?;
        let text = match response {
            Response::ProcessSamples(samples) => {
                format::process_samples_text(&samples, true)
            }
            other => {
                return Err(CliError::Unexpected(format!(
                    "expected ProcessSamples, got {}",
                    response_kind(&other)
                )));
            }
        };
        if once {
            print!("{text}");
            return Ok(ExitCode::SUCCESS);
        }
        print!("\x1b[2J\x1b[H");
        println!("Garud top - refreshed every {interval_ms} ms - Ctrl+C to exit");
        print!("{text}");
        let _ = std::io::stdout().flush();
        thread::sleep(Duration::from_millis(interval_ms));
    }
}

fn cmd_execsnoop(args: &[String]) -> Result<ExitCode, CliError> {
    let (interval_ms, once) = parse_interval(args, true)?;
    let mut client = PipeClient::new();
    let mut seen: HashSet<(u32, i64)> = HashSet::new();
    let mut baseline_done = false;
    loop {
        let response = expect(client.send(Request::ListProcesses)?, "Processes")?;
        let records = match response {
            Response::Processes(records) => records,
            other => {
                return Err(CliError::Unexpected(format!(
                    "expected Processes, got {}",
                    response_kind(&other)
                )));
            }
        };
        if !baseline_done {
            baseline_done = true;
            for record in &records {
                seen.insert((record.pid, record.start_time_ms));
            }
            if once {
                println!(
                    "# baseline: {} process(es) already running",
                    seen.len()
                );
                return Ok(ExitCode::SUCCESS);
            }
            println!(
                "# watching {} existing process(es) for new launches (Ctrl+C to stop)",
                seen.len()
            );
        } else {
            let mut launches: Vec<_> = records
                .into_iter()
                .filter(|record| seen.insert((record.pid, record.start_time_ms)))
                .collect();
            launches.sort_by_key(|record| (record.start_time_ms, record.pid));
            for record in launches {
                println!(
                    "{} pid={} ppid={} user={} image={} cmd={}",
                    format::format_timestamp_ms(record.start_time_ms),
                    record.pid,
                    record.parent_pid,
                    record.user,
                    record.image_path,
                    if record.command_line.trim().is_empty() {
                        "-"
                    } else {
                        record.command_line.as_str()
                    }
                );
            }
            let _ = std::io::stdout().flush();
        }
        thread::sleep(Duration::from_millis(interval_ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_lists_commands_and_has_no_fixed_paths() {
        let text = usage();
        for command in [
            "status",
            "snapshot",
            "top",
            "processes",
            "samples",
            "execsnoop",
            "history",
            "events",
            "sockets",
            "rules",
            "kill",
            "kill-tree",
            "suspend",
            "resume",
            "mcp",
        ] {
            assert!(text.contains(command), "missing {command}: {text}");
        }
        assert!(!text.contains("ProgramData"), "{text}");
        assert!(!text.contains("C:\\"), "{text}");
        assert!(!text.contains("D:\\"), "{text}");
    }

    #[test]
    fn firewall_modes_and_targets_parse() {
        assert_eq!(parse_mode("LAN_ONLY").expect("mode"), FirewallMode::LanOnly);
        assert_eq!(
            parse_mode("block-remote-endpoint").expect("mode"),
            FirewallMode::BlockRemoteEndpoint
        );
        assert_eq!(
            parse_target("203.0.113.10").expect("target"),
            RuleTarget::Ip("203.0.113.10".to_string())
        );
        assert_eq!(
            parse_target("port:443").expect("target"),
            RuleTarget::Port(443)
        );
        let err = parse_target("ads.example").expect_err("domain must be refused");
        assert!(err.to_string().contains("not implemented"));
    }

    #[test]
    fn history_range_and_resolution_flags_parse() {
        let args = vec![
            "--from-ms".to_string(),
            "1000".to_string(),
            "--to-ms".to_string(),
            "5000".to_string(),
        ];
        let (from, to) = parse_time_range(&args, 300).expect("range");
        assert_eq!((from, to), (1000, 5000));
        assert_eq!(
            parse_resolution("10s").expect("resolution"),
            HistoryResolution::TenSeconds
        );
        assert_eq!(
            parse_resolution("minute").expect("resolution"),
            HistoryResolution::Minute
        );
    }
}
