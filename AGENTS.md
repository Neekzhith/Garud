# AGENTS.md — Garud

This file is the engineering contract for Garud. All agents and humans must read it before they change the code. The rules are added one rule set at a time.

## 1. Project identity

**Garud** is a Windows 10/11 system monitor, forensic process inspector, and per-app firewall.

- **Language:** 100% Rust. No C, C++, or scripting language in the product.
- **Shape:** lightweight and serverless. It needs no cloud account, no backend, and no external service. It runs fully on the local machine.
- **License:** open source.
- **Platform:** Windows 10 and Windows 11, x64.

Garud is a standalone product. It does not extend, wrap, or replace another product.

### 1.1 Repository

| Item | Value |
| --- | --- |
| Project root | `.` |
| Layout | Cargo workspace, 4 core member crates + 2 minimal Win32 UI helpers (`crates/garud-snap`, `crates/garud-tray`) (see Rule Set 1) |
| Source language | Rust |

### 1.2 Binaries

| Binary | Crate | Role |
| --- | --- | --- |
| `garud-daemon.exe` | `crates/garud-daemon` | Background engine. Collects system and process data, enforces firewall rules, and serves the IPC API. |
| `garud-ui.exe` | `crates/garud-ui` | Desktop interface. Shows live data and sends commands to the daemon over IPC. |
| `garud.exe` | `crates/garud-cli` | Command-line tool. Installs, controls, and queries the product. |

### 1.3 Windows Service

| Item | Value |
| --- | --- |
| Service name | `GarudService` |
| Service host | `garud-daemon.exe` |

`GarudService` starts at boot under a system account. It keeps the monitor and the firewall active when no user is logged in.

### 1.4 Named Pipe

| Item | Value |
| --- | --- |
| Pipe path | `\\.\pipe\garud_ipc` |

The named pipe is the only channel between `garud-ui.exe` / `garud.exe` and the daemon. The pipe is local to the machine. The daemon must validate every message it receives on the pipe.

### 1.5 Data directory

| Item | Value |
| --- | --- |
| Data directory | `<exe_dir>\data` (portable folder beside the executable) |

The data directory holds configuration, firewall rules, logs (`data\logs\daemon.log`), and event history. All persistent state lives here, so the Garud folder can be moved anywhere on Windows. Nothing persistent goes in the user profile, the registry, or other install folders. A read-only folder is reported as a clear startup error.

## 2. Engineering rules

The rule sets are binding. A change that breaks a rule set must not be merged.

### Rule Set 1 — Architecture, Security & Anti-Lockout Guardrails

#### 1.1 Four-crate Cargo workspace (+ `garud-snap` helper)

The workspace has four core member crates, plus two narrow Win32 UI helper crates (`crates/garud-snap`, `crates/garud-tray`) added so `garud-ui` can keep `#![forbid(unsafe_code)]`. Each crate has one job.

| Crate | Job |
| --- | --- |
| `crates/core-ipc` | Shared telemetry structs, rule schemas, and binary IPC framing (serde + bincode) over the Named Pipe `\\.\pipe\garud_ipc`, plus resolving `<exe_dir>\data`. This crate defines the contract. It holds no Windows API calls and no business logic. |
| `crates/garud-daemon` | Privileged background service. Runs in `--console` mode for development and testing, and in Windows Service mode for production. |
| `crates/garud-ui` | Desktop interface. Runs strictly as an unprivileged user process. Talks to `garud-daemon` only over the Named Pipe. |
| `crates/garud-cli` | Terminal companion. Compiles to `garud.exe`. Uses `ratatui` for the terminal interface and `clap` for argument parsing. |
| `crates/garud-snap` | Minimal Win32 `SetWindowSubclass` helper used solely by `garud-ui` for Windows 11 Snap Layouts (`HTMAXBUTTON` hit-testing and `WS_MAXIMIZEBOX \| WS_THICKFRAME` styles). |
| `crates/garud-tray` | Minimal Win32 system tray, close-to-tray, and `Win+Ctrl+G` global hotkey helper used solely by `garud-ui`. |

`garud-daemon` uses only signed inbox Windows user-mode APIs:

- ETW
- WFP
- Win32
- `NtQuerySystemInformation`

`garud-daemon` stores its data with `rusqlite` (`features = ["bundled"]`).

These prohibitions are absolute:

- Zero custom `.sys` kernel drivers. Garud loads no driver of its own.
- Zero telemetry and zero external backend servers. Garud sends no data off the machine; the optional GitHub Releases update check runs only if the user opts in or clicks "Check for updates" manually.

#### 1.2 Memory and supply-chain safety

- `#![forbid(unsafe_code)]` is enforced inside `crates/garud-ui`, `crates/garud-cli`, and `crates/core-ipc`.
- Windows FFI `unsafe` blocks are isolated in dedicated modules under `crates/garud-daemon/src/winapi/` and the two minimal Win32 UI helper crates (`crates/garud-snap/src/lib.rs`, `crates/garud-tray/src/lib.rs`). No `unsafe` block goes outside those locations.
- `.unwrap()` is not used in `garud-daemon` runtime paths. Use explicit error handling instead.
- Every change is checked with `cargo check --workspace` before it is called done.
- Only signed inbox Windows components and audited crates from the workspace file are used. A new dependency needs a stated reason.

#### 1.3 Anti-lockout guardrails

These rules protect the machine from Garud itself. They override every product feature.

- **Protected process allowlist.** This list is hardcoded and immutable:
  `csrss.exe`, `lsass.exe`, `smss.exe`, `wininit.exe`, `winlogon.exe`, `services.exe`, `svchost.exe`, `explorer.exe`, `dwm.exe`, `System`, `Registry`.

  No code path may kill, suspend, or block a process on this list. There is no setting, flag, or UI control that removes an entry from this list.
- **Startup bypass.** On startup, `garud-daemon` checks `GetAsyncKeyState(VK_LSHIFT)`. If Left Shift is held, the daemon starts in passive bypass mode. In passive bypass mode the daemon monitors only. It does not kill, suspend, or block anything.
- **Dynamic WFP sessions in development.** During development, the WFP engine session opens with `FWPM_SESSION_FLAG_DYNAMIC`. Test firewall rules then clear automatically when the daemon exits. A test machine must not keep stale rules after a crash.

#### 1.4 Clean repository hygiene

- Never reference third-party proprietary task managers, security tools, or competitors in `AGENTS.md`, `SPEC.md`, code comments, or UI strings.
- Describe Garud on its own terms, by what it does.
- This rule applies to all files that ship, and to all files that a contributor reads.
- **Task tracker.** `task.md` in the project root lists the milestones and their items. At the end of every completed task or milestone, update each finished item's checkbox in `task.md` from `[ ]` to `[x]`. Tick a box only when the item is done and checked.

### Rule Set 2 — Colorful Unified UI & Theme System

#### 2.1 UI framework

- `garud-ui` uses `eframe` / `egui`, with the **wgpu DirectX 12** backend.
- Graphs use `egui_plot`. Tables use `egui_extras::TableBuilder`.
- No other widget toolkit is added. The theme system builds on `egui` styles only.

#### 2.2 Unified Bento Grid monitor view

The main view is a Bento Grid (`charts.rs::render_dashboard`, `DashboardGrid::Grid3x2` default) of metric cards: CPU, Memory, GPU, Disk, Network, and Events. Cards share one linked timeline and one vertical hover crosshair; click-drag zooms the time range together across the grid. `MetricTab::Cpu` is the default open tab.

Below the grid:

- **Process table.** A virtualized table, so row count does not slow the UI. A toggle switches between **Grouped Apps** and **Forensic Tree**.
- **Inspector drawer.** A right-side drawer slides out when the user clicks a row. It shows the detail of that process or app.

#### 2.3 Vibrant color theme (`theme.rs`)

A flat developer-grey interface is not acceptable. Every screen uses a designed palette.

**Default palette — Vibrant Obsidian:**

| Token | Value |
| --- | --- |
| Canvas | `#0B0E14` |
| Elevated cards | `#131822` |
| Borders | 1px `#222B3A` |
| Corner radius | 8px |

**Subsystem colors.** Each subsystem has one fixed color. The same color means the same subsystem on every screen.

| Subsystem | Color |
| --- | --- |
| CPU | Cyan `#38BDF8` |
| Temp | Amber `#F59E0B` |
| RAM | Violet `#A855F7` |
| GPU | Rose `#F43F5E` |
| Disk | Tangerine / Gold `#FB923C` / `#FACC15` |
| Network | Emerald / Teal `#10B981` / `#2DD4BF` |
| Alerts | Crimson `#EF4444` |

**Design details:**

- Graph area fills use translucent gradients.
- Table usage bars are heat-mapped: color shows the load level.
- Status pills are rounded. The set is: `Verified`, `Unknown`, `System`, `Local Only`, `Blocked`, `EcoQoS`.
- Typography uses **Segoe UI Variable** for text and **Cascadia Mono** for numbers and data.

**Theme presets.** Three presets ship built in: **Vibrant Obsidian** (default), **Synthwave Neon**, and **Crisp Light**. A preset changes the palette. It never changes the layout, the lane order, or the meaning of a subsystem color.

#### 2.4 Theme rules

- All colors, sizes, and fonts are defined in `theme.rs`. A widget must not hardcode a color.
- A new subsystem color needs a rule change first.
- A preset must keep text contrast readable on its own background.

## 3. Rule set index

| Set | Title | State |
| --- | --- | --- |
| 1 | Architecture, Security & Anti-Lockout Guardrails | Recorded |
| 2 | Colorful Unified UI & Theme System | Recorded |
| 3 | — | Next |
