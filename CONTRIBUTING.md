# Contributing to Garud

Thank you for contributing to Garud!

## Prerequisites

- Windows 10 or 11 (x64)
- Rust stable toolchain (`>= 1.77`, MSVC target)
- Windows SDK (`rc.exe`) for embedding icons and `VERSIONINFO` resources

## Workspace Layout

- `crates/core-ipc` — shared IPC framing, telemetry types, and rule schemas (`#![forbid(unsafe_code)]`)
- `crates/garud-daemon` — privileged telemetry, ETW, WFP, and SQLite engine (`unsafe` isolated under `src/winapi/`)
- `crates/garud-ui` — unprivileged `eframe`/`egui` desktop UI (`#![forbid(unsafe_code)]`)
- `crates/garud-cli` — `garud.exe` CLI & read-only MCP stdio server (`#![forbid(unsafe_code)]`)
- `crates/garud-snap` — minimal Win32 helper for Windows 11 Snap Layouts
- `crates/garud-tray` — minimal Win32 helper for system tray, numeric icons, floating popups, and global hotkeys

## Engineering Standards

- **100% Rust, driver-free, local-only:** no custom `.sys` drivers, no cloud calls, no scripting runtimes in the product.
- **Memory safety:** keep `#![forbid(unsafe_code)]` in `core-ipc`, `garud-cli`, and `garud-ui`. Confine all `unsafe` blocks to `crates/garud-daemon/src/winapi/`, `crates/garud-snap/src/lib.rs`, and `crates/garud-tray/src/lib.rs` (plus `popup.rs`). Avoid `.unwrap()` in daemon runtime paths.
- **Anti-lockout guardrails:** never weaken the protected process allowlist or Left Shift passive bypass mode.
- **No new external crates without clear justification** (and confirm license compatibility with GPL-3.0).
- **Line endings:** use LF (`\n`), not CRLF.
- **Repository hygiene:** describe Garud on its own terms; do not reference third-party proprietary task managers or security tools in code, comments, UI strings, or docs. Never commit `data\`, `.db`, `.log`, `.exe`, or local dev paths.

## Before Opening a Pull Request

Run all checks locally on Windows:

```powershell
cargo check --workspace
cargo check -p garud-tray
cargo test --workspace
```

Confirm new code handles errors explicitly, stays portable under `<exe_dir>\data`, and keeps `garud-daemon` / `garud-ui` tests passing.

## License

By submitting a contribution, you agree that it will be licensed under the [GNU General Public License v3.0](LICENSE).
