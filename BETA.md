# Garud v0.1.0-beta.1 — Beta Release Notes

Thank you for testing **Garud v0.1.0-beta.1** (Windows 10/11 x64, driver-free, local-only).

## Quick Install

1. Download **`Garud-Setup-v0.1.0-beta.1-win64.exe`** from [GitHub Releases](https://github.com/Neekzhith/Garud/releases).
2. *(Recommended)* Verify the SHA-256 checksum against `SHA256SUMS.txt` (and optional GitHub build attestation):
   ```powershell
   Get-FileHash .\Garud-Setup-v0.1.0-beta.1-win64.exe -Algorithm SHA256
   # or:
   certutil -hashfile .\Garud-Setup-v0.1.0-beta.1-win64.exe SHA256
   gh attestation verify .\Garud-Setup-v0.1.0-beta.1-win64.exe -R Neekzhith/Garud
   ```
3. Run the installer (UAC prompt required to register `GarudService`). Choose any install directory, optional shortcuts, and optional login autostart for the UI.

**Unsigned beta notice:** `v0.1.0-beta.1` binaries are **not code-signed**. Windows SmartScreen or Defender may display an "Unknown publisher" warning on first run.

## Upgrading & Uninstalling

- **Upgrading:** run the newer `Garud-Setup-*.exe`. It stops `garud-ui.exe` and `GarudService`, replaces only the binaries, preserves `%ProgramData%\Garud`, `%LOCALAPPDATA%\Garud`, and active launch blocks, and restarts the service. *(In-app update notifications are planned for `beta.2`.)*
- **Uninstalling:** uninstall via **Windows Settings → Apps → Installed apps → Garud** (or the Start Menu shortcut). Uninstall runs `garud-daemon.exe --uninstall-service` **first** so Garud-owned IFEO launch blocks revert safely (unrelated third-party `Debugger` values are untouched), then asks whether to keep or delete saved history/settings.
- **Emergency bypass:** hold **Left Shift** while starting `garud-daemon.exe` to enter passive bypass mode (monitor only; no kills, suspends, or blocks).

## Optional Portable Mode (Advanced)

If you prefer the standalone zip (`Garud-v0.1.0-beta.1-win64.zip`), extract it to a writable folder (without `installed.marker`). All state stays in `<exe_dir>\data`. Run `garud-daemon.exe --install-service` / `--start-service` / `--uninstall-service` from an elevated prompt when managing the service manually. Always run `--uninstall-service` *before* deleting the folder or `data\`.

## Privileges, Tray & Alerts

- **Privileged controls require Admin:** any interactive user can view live telemetry in `garud-ui.exe`, while mutating/control actions (kill, suspend, launch blocks, firewall rules, auto-rules, alert settings, unlock, shutdown) require an elevated `Administrators` token. Clicking a control while unprivileged displays an inline **Restart as Admin** button.
- **Windows 11 tray overflow:** taskbar icons start hidden behind the **`^`** chevron. Pin Garud (and any enabled numeric metric icons) onto the taskbar if you want them always visible.
- **Close-to-tray:** closing the window hides Garud to the tray so custom floating alert popups keep firing even when Windows Notifications are in Do Not Disturb. Fully quitting pauses live popups while `GarudService` continues logging events to `garud.db`.

## Known Beta Limits

- **Database retention & compaction:** default `rollup_1m` retention is lowered to **30 days** in `v0.1.0-beta.1`. User-configurable retention presets (`Customize -> Storage`) and `PRAGMA auto_vacuum = INCREMENTAL` are planned for `beta.2`.
- **In-app update check:** planned for `beta.2`.
- **Standalone VPN / tunnel interfaces (`IF_TYPE_TUNNEL`):** some standalone VPN tunnel adapters may not be counted consistently until post-beta NIC tuning.
- **Paused compact RAM values (`—`):** on compact paused views, apps outside the top ranked snapshot window may display `—` for RAM instead of an estimated value.
- **Single-instance focus & global hotkeys:** if another app already owns `Win+Ctrl+A` or `Win+Alt+P`, Garud logs error `1409` and continues normally.
- **Narrow Inspector modal (`< 720 px`):** shows the `Details` tab to avoid clipping; widen the window for the full side-by-side tabbed drawer.
- **Monitor `All` custom builder:** parked post-beta.
- **Driver-free sensor limits:** temperatures and battery readings depend on hardware/OS sensors. Zero `.sys` drivers are used.

## Reporting Issues

Use the GitHub bug report template and include your Windows build, scaling, GPU(s), and Garud mode. **Do NOT attach raw `garud.db`, `knowledge.db`, or unredacted `daemon.log` files** — they contain local paths, command lines, usernames, and network endpoints.
