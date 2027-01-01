//! Fixed names and numbers shared by every Garud piece.

use std::path::{Path, PathBuf};

/// Windows service name. The service host is `garud-daemon.exe`.
pub const SERVICE_NAME: &str = "GarudService";

/// The only channel between the clients and the daemon.
pub const PIPE_NAME: &str = r"\\.\pipe\garud_ipc";

/// Name of the portable data folder placed beside the executable.
///
/// In portable/dev mode, every runtime file lives under `<exe_dir>\<DATA_DIR>`.
pub const DATA_DIR: &str = "data";

/// Marker file placed beside installed executables by the Windows installer.
///
/// When present, daemon state lives under `%ProgramData%\Garud` and per-user UI
/// settings live under `%LOCALAPPDATA%\Garud`. When absent, portable mode uses
/// `<exe_dir>\data`.
pub const INSTALLED_MARKER: &str = "installed.marker";

/// Name of the per-machine / per-user folder created in installed mode.
pub const APP_DIR_NAME: &str = "Garud";

fn exe_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe()
        .map_err(|err| format!("cannot resolve the Garud executable path: {err}"))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "Garud executable path {} has no parent folder",
                exe.display()
            )
        })
}

/// Returns `true` when running from a standard installed layout (marked by
/// `<exe_dir>\installed.marker`).
pub fn is_installed_mode() -> bool {
    exe_dir()
        .map(|dir| dir.join(INSTALLED_MARKER).is_file())
        .unwrap_or(false)
}

/// Pure helper resolving daemon/service data directory for installed vs portable mode.
pub fn resolve_daemon_data_dir(
    exe_dir: &Path,
    installed: bool,
    program_data: Option<&Path>,
) -> Result<PathBuf, String> {
    if installed {
        let base = program_data.filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| {
            "ProgramData environment variable is not set for installed Garud mode".to_string()
        })?;
        Ok(base.join(APP_DIR_NAME))
    } else {
        Ok(exe_dir.join(DATA_DIR))
    }
}

/// Pure helper resolving per-user UI config directory for installed vs portable mode.
pub fn resolve_ui_data_dir(
    exe_dir: &Path,
    installed: bool,
    local_app_data: Option<&Path>,
) -> Result<PathBuf, String> {
    if installed {
        let base = local_app_data.filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| {
            "LOCALAPPDATA environment variable is not set for installed Garud mode".to_string()
        })?;
        Ok(base.join(APP_DIR_NAME))
    } else {
        Ok(exe_dir.join(DATA_DIR))
    }
}

/// Resolves the daemon data folder:
/// - **Portable / dev mode:** `<exe_dir>\data`
/// - **Installed mode (`installed.marker` present):** `%ProgramData%\Garud`
pub fn data_dir() -> Result<PathBuf, String> {
    let dir = exe_dir()?;
    let installed = dir.join(INSTALLED_MARKER).is_file();
    let program_data = std::env::var_os("ProgramData").map(PathBuf::from);
    resolve_daemon_data_dir(&dir, installed, program_data.as_deref())
}

/// Resolves the UI preferences folder:
/// - **Portable / dev mode:** `<exe_dir>\data`
/// - **Installed mode (`installed.marker` present):** `%LOCALAPPDATA%\Garud`
pub fn ui_data_dir() -> Result<PathBuf, String> {
    let dir = exe_dir()?;
    let installed = dir.join(INSTALLED_MARKER).is_file();
    let local_app_data = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    resolve_ui_data_dir(&dir, installed, local_app_data.as_deref())
}

/// Bumped when a change breaks wire compatibility.
///
/// A client and a daemon with different numbers must not exchange messages.
pub const PROTOCOL_VERSION: u32 = 11;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_dir_sits_beside_the_executable() {
        let exe = std::env::current_exe().expect("current exe");
        let dir = data_dir().expect("data dir");
        assert_eq!(dir.file_name().and_then(|name| name.to_str()), Some(DATA_DIR));
        assert_eq!(dir.parent(), exe.parent());
    }

    #[test]
    fn installed_mode_splits_daemon_and_ui_paths() {
        let exe_dir = Path::new(r"C:\Program Files\Garud");
        let pd = Path::new(r"C:\ProgramData");
        let lad = Path::new(r"C:\Users\Test\AppData\Local");

        assert_eq!(
            resolve_daemon_data_dir(exe_dir, false, Some(pd)).unwrap(),
            Path::new(r"C:\Program Files\Garud\data")
        );
        assert_eq!(
            resolve_ui_data_dir(exe_dir, false, Some(lad)).unwrap(),
            Path::new(r"C:\Program Files\Garud\data")
        );
        assert_eq!(
            resolve_daemon_data_dir(exe_dir, true, Some(pd)).unwrap(),
            Path::new(r"C:\ProgramData\Garud")
        );
        assert_eq!(
            resolve_ui_data_dir(exe_dir, true, Some(lad)).unwrap(),
            Path::new(r"C:\Users\Test\AppData\Local\Garud")
        );
        assert!(resolve_daemon_data_dir(exe_dir, true, None).is_err());
        assert!(resolve_ui_data_dir(exe_dir, true, None).is_err());
    }
}
