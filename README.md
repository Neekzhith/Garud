<div align="center">

<a href="https://github.com/Neekzhith/Garud/releases">
  <img src="assets/readme-hero.svg" alt="Garud — Driver-free system monitor, forensic process inspector, and per-app firewall" width="100%" />
</a>

<br />

[![Release](https://img.shields.io/badge/release-v0.1.0--beta.1-38BDF8?style=flat-square)](https://github.com/Neekzhith/Garud/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0F172A?style=flat-square)](https://github.com/Neekzhith/Garud/releases)
[![Rust](https://img.shields.io/badge/built%20with-100%25%20Rust-FB923C?style=flat-square)](Cargo.toml)
[![License](https://img.shields.io/badge/license-GPL--3.0--only-10B981?style=flat-square)](LICENSE)

<br />

[**⬇ Download Installer (`Garud-Setup-v0.1.0-beta.1-win64.exe`)**](https://github.com/Neekzhith/Garud/releases/tag/v0.1.0-beta.1)
&nbsp;·&nbsp;
[Beta Notes](BETA.md)
&nbsp;·&nbsp;
[Security Policy](SECURITY.md)
&nbsp;·&nbsp;
[Contribute](CONTRIBUTING.md)

<sub>Pre-release beta · Binaries are currently unsigned · Zero telemetry · Opt-in update checks only</sub>

</div>

---

## See every spike, socket, and silent app — without a kernel driver

Garud watches your Windows PC using only signed inbox user-mode APIs (`ETW`, `WFP`, `Win32`, and `NtQuerySystemInformation`). No `.sys` driver, no cloud account, no hidden uploads — just clear telemetry, reversible controls, and a UI designed to stay calm and readable.

<p align="center">
  <img src="assets/readme-bento.svg" alt="Illustrated preview of Garud's Live Bento Monitor with CPU, Memory, GPU 0/1, Disk, Network, Processes, and linked timeline scrubber" width="100%" />
</p>

<p align="center">
  <img src="docs/screenshots/monitor.png" alt="Garud Live Bento Monitor — All grid view with CPU, Memory, GPU, Disk, Network, Processes, linked scrubber, and Running Apps" width="100%" />
</p>
<p align="center">
  <img src="docs/screenshots/monitor1.png" alt="Garud Monitor — focused CPU tab with Overall graph, idle-time overlay, linked scrubber, and Running Apps" width="49%" />
  <img src="docs/screenshots/inspector.png" alt="Garud Forensic Inspector screenshot" width="49%"  />
</p>
<p align="center">
  <img src="docs/screenshots/apps.png" alt="Garud Apps & Rules screenshot" width="49%"  />
  <img src="docs/screenshots/customize.png" alt="Garud Customize settings screenshot" width="49%" />
</p>
<p align="center">
  <img src="docs/screenshots/events.png" alt="Garud Events timeline screenshot" width="100%" />
</p>
<p align="center">
  <sub>Captured running Garud with in-memory sample telemetry (no real host data). Mic, camera, and location badges shown in sample events reflect UI previews being tuned for <code>beta.2</code>.</sub>
</p>

<p align="center">
  <img src="assets/readme-features.svg" alt="Illustrated previews of Garud Forensic Inspector, reversible Firewall & IFEO controls, and DND-bypass floating alerts with live numeric tray icons" width="100%" />
</p>

---

## How it works under the hood

<p align="center">
  <img src="assets/readme-architecture.svg" alt="Garud architecture diagram: signed Windows APIs -> garud-daemon -> Named Pipe split boundary -> garud-ui, garud-tray, and garud CLI/MCP" width="100%" />
</p>

- **Read-only by default:** any interactive user can view live graphs, processes, rules, events, and history without Administrator rights.
- **Admin gate on changes:** mutating actions (kill, suspend, launch blocks, firewall rules, auto-rules, unlock, settings) require an elevated `Administrators` token — click the **`Read-only · Restart as Admin`** pill anytime for a clean UAC handoff.
- **Anti-lockout first:** core Windows processes and Garud's own binaries (`garud-daemon.exe`, `garud-ui.exe`, `garud.exe`) are protected from accidental kill or launch blocks, holding **Left Shift** during daemon startup enters **passive bypass mode**, and dynamic WFP sessions clear filters cleanly if the daemon exits (failing open rather than stranding your network).

---

## Built-in Themes (`Ctrl+T` for Light / Dark)

<p align="center">
  <img src="assets/readme-themes.svg" alt="Garud built-in theme presets: Vibrant Obsidian, Synthwave Neon, and Crisp Light" width="100%" />
</p>

---

## Install in 30 seconds

1. Download **`Garud-Setup-v0.1.0-beta.1-win64.exe`** from [**GitHub Releases**](https://github.com/Neekzhith/Garud/releases).
2. Verify the checksum against `SHA256SUMS.txt` from the release page *(beta binaries are unsigned, so Windows SmartScreen or Defender may show an "Unknown publisher" prompt)*:
   ```powershell
   Get-FileHash .\Garud-Setup-v0.1.0-beta.1-win64.exe -Algorithm SHA256
   gh attestation verify .\Garud-Setup-v0.1.0-beta.1-win64.exe -R Neekzhith/Garud
   ```
   - **VirusTotal (`v0.1.0-beta.1`):** [Installer `3/59`](https://www.virustotal.com/gui/file/8834cf112dd68665952b4188b7fc54dcf6c25e68c53e8aa757e4ec7770a8bff7) *(generic ML/heuristic flags from Arctic Wolf, DeepInstinct & SecureAge on the unsigned Inno Setup installer)* · [Portable zip `0/67`](https://www.virustotal.com/gui/file/6e96082f5dd6ade12d372f1cdd72979ede7e01739e34fe562c4af0e77c037789) *(among engines that processed the archive; Arctic Wolf & SecureAge reported "Unable to process file type")*
3. Run the installer. Pick any folder, shortcuts, login autostart, and whether you want **opt-in GitHub release alerts** or a **completely offline** setup. `GarudService` registers and starts automatically — zero PowerShell required.

> **Windows 11 tip:** New tray icons start behind the **`^`** chevron near the clock. Pin Garud (and any enabled numeric metric icons) onto the taskbar to keep them visible. Closing the window hides to the tray so floating alerts keep working even when Windows Do Not Disturb is on.

---

## Technical Details

<details>
<summary><strong>Upgrading, Uninstalling &amp; Portable Mode</strong></summary>
<br />

- **Upgrade:** run a newer `Garud-Setup-*.exe`. It stops Garud, replaces only the binaries, preserves `%ProgramData%\Garud`, `%LOCALAPPDATA%\Garud`, and active launch blocks, and restarts `GarudService`.
- **Uninstall:** use **Windows Settings → Apps → Installed apps → Garud → Uninstall**. Uninstall removes `GarudService` and safely reverts Garud-owned IFEO launch blocks *before* asking whether to keep or delete saved data.
- **Portable mode (advanced):** extract the optional zip (without `installed.marker`) to a writable folder. All state stays in `<exe_dir>\data`. Run `garud-daemon.exe --install-service` / `--start-service` / `--uninstall-service` elevated when managing the service manually — always run `--uninstall-service` *before* deleting `data\`.

</details>

<details>
<summary><strong>Workspace Crates &amp; Safety Guarantees</strong></summary>
<br />

| Component | Role |
| --- | --- |
| `garud-daemon.exe` (`crates/garud-daemon`) | Privileged background engine (`GarudService` or `--console`). `unsafe` isolated under `src/winapi/`. |
| `garud-ui.exe` (`crates/garud-ui`) | Desktop interface (`eframe`/`egui` + `wgpu` DX12 with WARP fallback). `#![forbid(unsafe_code)]`. |
| `garud.exe` (`crates/garud-cli`) | Terminal companion &amp; read-only `garud mcp` stdio server. `#![forbid(unsafe_code)]`. |
| `crates/core-ipc` | Shared IPC protocol, framing, schemas, and installed-vs-portable path resolution. `#![forbid(unsafe_code)]`. |
| `crates/garud-snap` · `crates/garud-tray` | Narrow Win32 helpers for Snap Layouts, numeric tray icons, DND-bypass floating popups, hotkeys, and elevation handoff. |

</details>

<details>
<summary><strong>Privacy, Shortcuts &amp; Building from Source</strong></summary>
<br />

- **Privacy:** zero telemetry, zero cloud accounts, zero crash uploads. `api.github.com/repos/Neekzhith/Garud/releases` is contacted **only** if you opt in during setup / `Customize` or click **Check for updates** manually.
- **Local storage:** telemetry is stored locally in `%ProgramData%\Garud` (or `<exe_dir>\data` in portable mode) with 1-minute rollups (`rollup_1m`) currently retained for **30 days** (`Customize` → `Storage` controls are planned for `beta.2`).
- **Global shortcuts:** `Win+Ctrl+G` summon · `Win+Ctrl+A` show/hide · `Win+Alt+P` quick timeline pin *(if another app already holds a chord, Garud leaves it alone and keeps running)*
- **In-app shortcuts:** `Ctrl+1..4` tabs · `Ctrl+,` Customize · `Ctrl+T` Light/Dark · `Ctrl+=`/`-`/`0` zoom (`80%`–`180%`) · `Ctrl+F` search · `Ctrl+Shift+N` manual pin

```powershell
# Windows 10/11 (x64), Rust stable (>= 1.95 for eframe/egui 0.38.1, MSVC), Windows SDK (rc.exe)
cargo check --workspace
cargo check -p garud-tray
cargo test --workspace
cargo build --release --workspace

# Optional: compile the Inno Setup installer into dist\
iscc installer\garud.iss
```

</details>

---

<div align="center">

**[Beta Release Notes](BETA.md)** &nbsp;·&nbsp; **[Security Policy](SECURITY.md)** &nbsp;·&nbsp; **[Contributing](CONTRIBUTING.md)** &nbsp;·&nbsp; **[GPL-3.0-only](LICENSE)**

<sub>Independent, open-source, and local-first — built in Rust for Windows.</sub>

</div>
