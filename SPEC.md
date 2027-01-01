# SPEC.md — Garud

Garud is a standalone, lightweight, serverless, open-source Windows 10/11 system monitor, forensic process inspector, and per-app firewall. It is written in 100% Rust.

This file defines the complete feature set. `AGENTS.md` holds the engineering rules. If the two disagree, `AGENTS.md` wins and this file gets a correction.

## 1. Scope

### 1.1 Goal

One window shows what the machine is doing, what each process is, and what each process may reach. All data stays on the local machine.

### 1.2 Non-goals

- No cloud account, no telemetry upload, no external server.
- No custom kernel driver. Only inbox Windows user-mode APIs.
- No antivirus engine and no file-content scanning.
- No macOS or Linux support.

### 1.3 Product shape

| Piece | Crate | Rule |
| --- | --- | --- |
| Privileged engine, `GarudService` | `crates/garud-daemon` | Runs as a system account. Owns all data and all enforcement. **(Windows Service mode is deferred post-alpha; `--console` mode only in alpha.)** |
| Desktop window | `crates/garud-ui` | Unprivileged user process. No UAC prompt on open. If the daemon is not running, shows the sibling start command and reconnects automatically. |
| Terminal tool | `crates/garud-cli` → `garud.exe` | Uses the same pipe as the UI. No direct data access. |
| Shared contract | `crates/core-ipc` | Structs, schemas, framing. No OS calls. |

Transport is the Named Pipe `\\.\pipe\garud_ipc` with serde + bincode framing. Storage is `<exe_dir>\data` beside the executable, so the folder is portable.

## 2. Module A — Tiered Time-Machine History

Garud keeps a short, detailed history and a long, coarse history. The timeline scrubber reads from all three tiers.

### 2.1 Write path

1. The collector samples once per second.
2. Each sample goes to a SQLite ring buffer in WAL mode. The ring buffer is bounded by row count and by age, so it cannot grow without limit.
3. A downsampler folds the ring buffer into `raw_1s`.

### 2.2 Tables and retention

| Table | Resolution | Default retention | Content |
| --- | --- | --- | --- |
| ring buffer | 1 s | minutes | Newest samples, not yet folded. Fast writes. |
| `raw_1s` | 1 s | 24 hours | Full-fidelity samples for every lane. |
| `rollup_10s` | 10 s | 7 days | Min, max, and average per series. |
| `rollup_1m` | 1 minute | configurable, multi-year | Min, max, and average per series. |

### 2.3 Rules

- Retention for `rollup_1m` is a user setting. Raise it only with a warning about disk size.
- Each rollup row stores min, max, and average, so a peak stays visible after downsampling.
- Pruning runs on a timer. It deletes by age, in bounded batches, so the daemon never blocks.
- The scrubber picks the best table for the visible span: `raw_1s` for hours, `rollup_10s` for days, `rollup_1m` beyond that.
- Event pins (Module D and Module B) are stored in their own table with full detail. They are never downsampled away.

## 3. Module B — Forensic Process Tree & Controls

### 3.1 Capture

- A listener on ETW provider `Microsoft-Windows-Kernel-Process` records process start and stop.
- The listener must catch processes that live less than 50 ms. Samples must not be lost between polls.
- Each process record holds: PID, parent PID, image path, full command line with arguments, start time, end time, user, session, and integrity level.
- Records form a parent-child tree. A reused PID must not merge two different processes. Use start time as part of the identity key.

### 3.2 Signature check

- Authenticode status comes from `WinVerifyTrust`.
- Each process shows: `Verified`, `Unsigned`, or `Invalid`, with publisher and signer subject when present.
- The check runs off the sampling thread. A slow check must not delay capture.
- Results are cached by file path, size, and modification time; a changed file is re-checked.

### 3.3 Controls

| Control | Effect |
| --- | --- |
| Kill | Ends one process. |
| Kill Tree | Ends the process and its descendants. |
| Suspend | Pauses the process. |
| Resume | Continues a suspended process. |
| Block App | Blocks the executable by path. |
| Block Publisher | Blocks a publisher certificate. |

### 3.4 Guardrails

- Every control action is checked against the protected process allowlist in `AGENTS.md` Rule Set 1, before the action runs. A blocked target returns a clear refusal, not a silent no-op.
- Kill Tree stops at a protected process and reports a partial result.
- Passive bypass mode disables every control action.
- Every action is written to an audit log with time, target, actor, and result.

## 4. Module C — Granular WFP Firewall & Live Sockets

### 4.1 Observation

- Live TCP and UDP sockets are read per process, with local and remote address, port, and state.
- A DNS ETW listener attributes domains to connections. When a domain is known, the UI shows the domain, not only the IP.
- Attribution is best effort. When Garud cannot tie a connection to a domain, it shows the IP and says so.

### 4.2 Per-app rule modes

| Mode | Behavior |
| --- | --- |
| Allow All | No restriction. |
| Block Internet | LAN is allowed, WAN is blocked. |
| LAN Only | RFC1918 subnets are allowed. All WAN traffic is blocked. |
| Block Specific | Blocks listed IPs or ports; domain targets are rejected with a "not implemented yet" error because WFP layers match addresses, not names. **(Domain-target WFP blocking is deferred post-alpha.)** |

- Rules are stored in `<exe_dir>\data` beside the executable and applied through WFP.
- In development, the WFP session uses `FWPM_SESSION_FLAG_DYNAMIC`, so test rules clear when the daemon exits.
- A block must not lock out the desktop. Protected processes from Rule Set 1 are never blocked.
- Changing a rule takes effect within one second and is confirmed back to the UI.

### 4.3 Safety

- Garud must not block its own pipe traffic.
- A rule that would block all traffic for a protected process is refused.
- The user can turn enforcement off from the tray without a restart. Monitoring continues.

## 5. Module D — Privacy & System Tamper Watchdog

### 5.1 Privacy watch

- A `RegNotifyChangeKeyValue` watcher follows `CapabilityAccessManager\ConsentStore` for webcam, microphone, and location.
- A change raises a desktop alert and adds a timeline pin, with the app name and the time.
- Alerts are rate-limited per app, so one busy app cannot flood the screen.

### 5.2 Tamper watch

Garud watches these locations and adds a pin on each relevant change:

| Target | Concern |
| --- | --- |
| `hosts` file | Redirected or blocked domains. |
| Startup folder | New auto-start entry. |
| `Run` keys | New auto-start entry. |
| Browser extensions | New or changed extension. |

### 5.3 Rules

- Monitoring is read-only. The watchdog never reverts a change by itself.
- Each change stores before and after values when Garud can read them.
- The first read of a location is a baseline, not an alert.
- A watcher handles registry notifications that fire more than once per change, without duplicate pins.

## 6. Module E — Smart Auto-Rules

### 6.1 File

`data\rules.toml` beside the executable holds the auto-rules.

### 6.2 Rule types

| Rule | Effect |
| --- | --- |
| CPU priority | Sets a static priority class for a matched process. |
| Core affinity | Pins a process to a set of cores. |
| EcoQoS | Applies Windows EcoQoS to a matched process. |
| Battery saver | Trigger: on battery. Applies the rules marked for battery mode. |
| Fullscreen game | Trigger: a fullscreen game runs. Applies the rules marked for game mode. |
| Compiler | Trigger: a compiler process runs. Applies the rules marked for build mode. |

### 6.3 Rules

- A match uses the executable name and, optionally, the full path or publisher.
- Garud changes performance settings only. It never changes security settings through this file.
- A trigger applies on entry and reverts on exit, so a setting does not stay after the cause is gone.
- A protected process is never modified.
- A malformed file is reported in the UI with the line number. Garud keeps running with the last good rules.

## 7. Module F — File-Lock Finder & Offline App Insights

### 7.1 File-lock finder

- The user gives a file or folder path. Garud queries open system handles with `NtQuerySystemInformation`.
- The result lists each holding process, its PID, and its handle type.
- One-click unlock closes the listed handles after an explicit confirmation.
- The handle query is read-only and unprivileged where Windows allows it. A failed query returns an error message, not a crash.
- Unlock never touches a protected process handle.

### 7.2 Offline app insights

- Garud reads `VS_VERSION_INFO` from a PE file on disk, without running the file. This gives product name, company, version, and description.
- An embedded SQLite knowledge base maps common Windows and third-party binaries to a short description and a category.
- The knowledge base ships with the product and is read-only at runtime. The UI marks a knowledge-base answer as reference data, and marks a PE answer as file data.

## 8. Module G — CLI, Local MCP & LAN Mode

### 8.1 Terminal views

| Command | View |
| --- | --- |
| `garud top` | Live table of processes, refreshed in place. |
| `garud execsnoop` | Live stream of new process launches. |

- Both views use `ratatui` for layout and `clap` for parsing. **(`garud top` and `garud execsnoop` are deferred post-alpha; the current CLI uses a hand-rolled arg parser.)**
- Both read the daemon over the Named Pipe. The CLI does not open the database.
- When the daemon is not running, the CLI says so and gives the start command.

### 8.2 Local MCP server

- `garud mcp` starts a read-only Model Context Protocol server over stdio.
- Read-only means: query processes, events, rules, and history. No kill, no suspend, no rule change, no unlock.
- The server exposes no path outside `<exe_dir>\data` and no raw database handle.
- The MCP server sends nothing over the network.

### 8.3 LAN mode

- LAN mode streams telemetry from other Garud machines on the same network, or over an encrypted peer-to-peer mesh that the user runs.
- Traffic is encrypted end to end. Each machine pairs with a shared key or a trusted peer list, set by the user.
- There is no cloud account and no relay server. Machines connect directly.
- A remote machine's data shows in the same lanes and table, with a machine label.
- Remote machines are read-only in the UI. Enforcement always happens on the machine that owns the process.
- LAN mode is off by default. It needs an explicit enable and a key before it opens a port. **(Deferred post-alpha.)**

### 8.4 Rules

- Every pipe message is validated by the daemon. The daemon does not trust the caller, even on the local pipe.
- The pipe DACL grants full control to LocalSystem (`SY`) and Administrators (`BA`), and grants interactive users (`IU`) duplex read/write rights without `FILE_CREATE_PIPE_INSTANCE` (0x0004). Everyone (`WD`) has no access, remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`). Only the first pipe instance carries `FILE_FLAG_FIRST_PIPE_INSTANCE` so another process cannot pre-create or squat the pipe name; later instances are ordinary duplex instances that accept further clients.
- Clients request only read/write data access without `FILE_CREATE_PIPE_INSTANCE`, so unprivileged `garud-ui.exe` and `garud.exe` can connect to an elevated or system daemon.
- Any process running as the interactive user can send requests over the pipe, including controls such as kill, firewall changes, and unlock. The pipe ACL isolates Garud from remote callers and other Windows accounts, not from other processes of the same interactive user; the protected process allowlist, passive bypass mode, and per-request validation still apply to every request.
- The UI and the CLI share one protocol in `core-ipc`. No second private protocol.

## 9. Data and IPC contract

### 9.1 `core-ipc`

- Telemetry structs for each lane: CPU, memory, GPU, disk, network, events.
- Process record, socket record, rule schema, event pin, and audit entry.
- A request and response enum for each command, with an error type.
- Framing: length prefix + bincode. A frame has a size limit. An unknown or malformed frame closes the connection with a logged reason.

### 9.2 Storage

All state lives in `<exe_dir>\data` beside the executable:

| File | Content |
| --- | --- |
| `garud.db` | History tables, event pins, audit log. |
| `rules.toml` | Auto-rules from Module E. |
| `knowledge.db` | Read-only binary knowledge base. |
| `logs\daemon.log` | Daemon log. |
| `garud-ui.json` | UI theme and view preferences. |

If the install folder is read-only, Garud shows a clear startup error instead of
writing outside the portable folder. The UI still opens and keeps preference
changes in memory when its data folder cannot be written. `SystemRoot` /
`WINDIR` lookups are only used for Windows system files (fonts, system binaries,
Authenticode/PE checks, and OS watch locations).

### 9.3 Versioning

- The database schema has a version number and forward-only migrations. **(Migrations are deferred post-alpha; the alpha schema is created fresh.)**
- The IPC protocol has a version number. A version mismatch between UI and daemon gives a clear message, not a crash.

## 10. Acceptance themes

These apply to every module:

1. No action on a protected process, ever.
2. No unhandled panic in a daemon runtime path.
3. No visible stall in the UI while the daemon is busy.
4. No data leaves the machine unless LAN mode is on.
5. Every refusal tells the user why.
