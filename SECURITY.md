# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.0-beta.1` | Yes (pre-release security review active) |

## Architecture & Trust Boundary

Garud runs as two separate components on Windows 10/11 (x64):

- **`garud-daemon.exe` (`GarudService`)** — runs privileged (`LocalSystem`) to collect ETW/Win32 telemetry, enforce dynamic WFP firewall filters, and manage IFEO launch blocks.
- **`garud-ui.exe` / `garud.exe`** — clients communicating with the daemon strictly over the local Named Pipe `\\.\pipe\garud_ipc` (`PIPE_REJECT_REMOTE_CLIENTS` blocks all remote clients).

### IPC Authorization & Data Protection

- **Pipe DACL:** protected DACL (`D:P`) granting `SYSTEM` and `Administrators` full control, and Interactive Users (`IU`) read/write **without** `FILE_CREATE_PIPE_INSTANCE` (preventing pipe hijacking/squatting).
- **Per-request caller elevation check:** `garud-daemon` inspects every connected client's PID and token (`GetNamedPipeClientProcessId`, `TokenUser`, `TokenElevation`, and `TokenGroups`):
  - **Read-only / telemetry / status IPC** remains accessible to `IU` so standard-user `garud-ui.exe` can monitor normally.
  - **Mutating / control IPC** (`Kill*`, `Suspend*`, `Resume*`, `Disable*`, `SetAppRule`, `DeleteAppRule`, `SetEnforcement`, `SetMonitoringPaused`, `UnlockFile`, `SetAutoRule`, `DeleteAutoRule`, `ReloadAutoRules`, `SetAlertPrefs`, `CreateManualPin`, `DeleteManualPin`, `Shutdown`) requires `LocalSystem` or an elevated `Administrators` token and fails closed otherwise.
- **Audit logging:** every control attempt (accepted or denied) records the caller's PID and SID in `audit_log`.
- **Installed data folder permissions:** in installed mode (`installed.marker` present), daemon state lives under `%ProgramData%\Garud` with a protected DACL restricting access to `SYSTEM` and `Administrators` only. Per-user UI settings live separately under `%LOCALAPPDATA%\Garud`.
- **IFEO input validation:** `DisableApp` validates executable basenames (`.exe` suffix, max length 255, rejects `.`/`..`/invalid Windows filename characters) and enforces the hardcoded protected process allowlist.
- **Anti-lockout guardrails:** the protected process allowlist and **Left Shift** passive bypass mode override all control actions.

There are zero custom kernel drivers (`.sys`), zero cloud accounts, and zero telemetry. Garud contacts `api.github.com/repos/Neekzhith/Garud/releases` over HTTPS only when the user opts in to update notifications (via setup or `Customize`) or clicks **Check for updates** manually.

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities, privilege-escalation paths, or bypasses.

Instead, report privately through **GitHub Security Advisories** ("Report a vulnerability" on the repository's **Security** tab at `https://github.com/Neekzhith/Garud/security/advisories`). Include:

1. Affected version (`0.1.0-beta.1` or commit hash).
2. Exact reproduction steps or proof of concept.
3. Expected vs. actual security boundary behavior.
4. Windows version/build and whether `GarudService` or `--console` was used.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Known Pre-Release Notes

- **Unsigned binaries:** `v0.1.0-beta.1` executables and installer are not code-signed. Always verify downloads against `SHA256SUMS.txt`.
- **Read-only inspection endpoints:** `FindFileLocks`, `GetAppInsights`, `ListProcesses`, and `ListProcess{Modules,Privileges,Handles}` remain readable by `IU` in `beta.1` to support non-elevated monitoring. Specifically:
  - `GetAppInsights` runs `metadata` and SHA-256 hashing as `LocalSystem` on the requested path (size cap / caller restrictions tracked for `beta.2`).
  - `ListProcesses` exposes command lines and paths of other processes/sessions to interactive users.
- **Named Pipe read timeout (`pipe_server`):** client connections are capped at `MAX_CLIENTS = 32` without an idle read timeout yet; adding read timeouts is tracked for `beta.2`.
- **Dynamic WFP session fail-open:** firewall filters use `FWPM_SESSION_FLAG_DYNAMIC` for anti-lockout safety during beta, meaning blocked apps briefly fail open if `garud-daemon.exe` crashes or restarts until it recovers.
