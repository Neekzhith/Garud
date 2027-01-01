//! Embedded read-only knowledge base of common Windows and third-party binaries.
//!
//! The seed rows ship inside the binary. `create` writes `knowledge.db` once if
//! it is missing; every lookup opens the file read-only.

use std::path::{Path, PathBuf};

use core_ipc::KnowledgeBaseEntry;
use rusqlite::{Connection, OpenFlags, OptionalExtension};

/// Seed rows: (binary file name, short description, category).
const EMBEDDED_KB: &[(&str, &str, &str)] = &[
    ("notepad.exe", "Windows Notepad text editor", "Windows app"),
    ("cmd.exe", "Windows Command Processor", "Windows shell"),
    ("powershell.exe", "Windows PowerShell command shell", "Windows shell"),
    ("pwsh.exe", "PowerShell 7 command shell", "Windows shell"),
    ("conhost.exe", "Console Window Host", "Windows system"),
    ("explorer.exe", "Windows File Explorer shell", "Windows shell"),
    ("svchost.exe", "Service Host process for Windows services", "Windows system"),
    ("lsass.exe", "Local Security Authority process", "Windows security"),
    ("services.exe", "Service Control Manager", "Windows system"),
    ("winlogon.exe", "Windows Logon application", "Windows system"),
    ("csrss.exe", "Client Server Runtime process", "Windows system"),
    ("smss.exe", "Session Manager subsystem", "Windows system"),
    ("wininit.exe", "Windows Start-up application", "Windows system"),
    ("dwm.exe", "Desktop Window Manager", "Windows system"),
    ("taskmgr.exe", "Windows Task Manager", "Windows app"),
    ("msedge.exe", "Microsoft Edge browser", "Browser"),
    ("chrome.exe", "Google Chrome browser", "Browser"),
    ("firefox.exe", "Mozilla Firefox browser", "Browser"),
    ("code.exe", "Visual Studio Code editor", "Developer tool"),
    ("cargo.exe", "Rust Cargo build tool", "Developer tool"),
    ("rustc.exe", "Rust compiler", "Developer tool"),
    ("cl.exe", "Microsoft C/C++ compiler", "Developer tool"),
    ("link.exe", "Microsoft linker", "Developer tool"),
    ("git.exe", "Git version control tool", "Developer tool"),
    ("node.exe", "Node.js runtime", "Developer tool"),
    ("python.exe", "Python interpreter", "Developer tool"),
    ("wsl.exe", "Windows Subsystem for Linux launcher", "Developer tool"),
    ("ssh.exe", "OpenSSH client", "Network tool"),
    ("curl.exe", "Command-line URL transfer tool", "Network tool"),
    ("7z.exe", "7-Zip archive manager", "Utility"),
    ("vlc.exe", "VLC media player", "Media"),
    ("steam.exe", "Steam game client", "Gaming"),
    ("discord.exe", "Discord chat client", "Communication"),
    ("teams.exe", "Microsoft Teams client", "Communication"),
];

/// Handle to the on-disk read-only knowledge database.
#[derive(Debug, Clone)]
pub struct KnowledgeBase {
    path: PathBuf,
}

impl KnowledgeBase {
    /// Creates `knowledge.db` from the embedded seed when it is missing.
    pub fn create(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|err| format!("cannot create knowledge directory: {err}"))?;
            }
            let conn = Connection::open(path)
                .map_err(|err| format!("cannot create knowledge.db: {err}"))?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS kb (
                    binary_name TEXT PRIMARY KEY,
                    description TEXT NOT NULL,
                    category TEXT NOT NULL
                 );",
            )
            .map_err(|err| format!("cannot create knowledge schema: {err}"))?;
            for (name, description, category) in EMBEDDED_KB {
                conn.execute(
                    "INSERT OR IGNORE INTO kb (binary_name, description, category) \
                     VALUES (?1, ?2, ?3)",
                    rusqlite::params![name, description, category],
                )
                .map_err(|err| format!("cannot seed knowledge.db: {err}"))?;
            }
        }
        Ok(Self {
            path: path.to_path_buf(),
        })
    }

    /// Looks up one binary by file name, ignoring ASCII case.
    pub fn lookup(&self, exe_name: &str) -> Option<KnowledgeBaseEntry> {
        let key = exe_name.trim().to_ascii_lowercase();
        if key.is_empty() || !self.path.exists() {
            return None;
        }
        let conn = Connection::open_with_flags(&self.path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        conn.query_row(
            "SELECT binary_name, description, category FROM kb WHERE binary_name = ?1",
            [key],
            |row| {
                Ok(KnowledgeBaseEntry {
                    binary_name: row.get(0)?,
                    description: row.get(1)?,
                    category: row.get(2)?,
                })
            },
        )
        .optional()
        .ok()
        .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knowledge_base_round_trips_read_only_lookup() {
        let path = std::env::temp_dir().join(format!(
            "garud_kb_test_{}_{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let kb = KnowledgeBase::create(&path).expect("create kb");
        let entry = kb.lookup("NOTEPAD.EXE").expect("notepad entry");
        assert_eq!(entry.binary_name, "notepad.exe");
        assert!(!entry.description.is_empty());
        assert!(kb.lookup("no-such-binary.exe").is_none());
        let _ = std::fs::remove_file(&path);
    }
}
