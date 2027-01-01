//! Embeds `assets/garud.ico` into `garud-daemon.exe` using the existing Windows SDK
//! `rc.exe` (or MinGW `windres.exe`) with zero external crates.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn find_windows_rc() -> Option<PathBuf> {
    if let Some(rc_env) = env::var_os("RC") {
        let p = PathBuf::from(rc_env);
        if p.exists() {
            return Some(p);
        }
    }
    let kits_bin = env::var_os("ProgramFiles(x86)")
        .map(PathBuf::from)
        .map(|p| p.join("Windows Kits").join("10").join("bin"))?;
    let mut versions: Vec<PathBuf> = fs::read_dir(kits_bin)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.path().join("x64").join("rc.exe"))
        .filter(|p| p.exists())
        .collect();
    versions.sort();
    versions.pop()
}

fn compile_with_rc(rc_exe: &Path, rc_file: &Path, res_file: &Path) -> bool {
    let status = Command::new(rc_exe)
        .arg("/nologo")
        .arg("/fo")
        .arg(res_file)
        .arg(rc_file)
        .status();
    matches!(status, Ok(s) if s.success())
}

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir = match env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from) {
        Some(dir) => dir,
        None => return,
    };
    let ico_path = manifest_dir
        .join("..")
        .join("..")
        .join("assets")
        .join("garud.ico");
    let ico_canon = ico_path.canonicalize().unwrap_or(ico_path);
    println!("cargo:rerun-if-changed={}", ico_canon.display());
    println!("cargo:rerun-if-changed=build.rs");

    if !ico_canon.exists() {
        println!("cargo:warning=assets/garud.ico not found; skipping EXE icon embedding");
        return;
    }

    let out_dir = match env::var_os("OUT_DIR").map(PathBuf::from) {
        Some(dir) => dir,
        None => return,
    };
    let rc_file = out_dir.join("garud_icon.rc");
    // Strip Windows extended-length prefix (\\?\) which older rc.exe builds reject.
    let ico_str = ico_canon.to_string_lossy();
    let ico_clean = ico_str
        .strip_prefix(r"\\?\")
        .unwrap_or(&ico_str)
        .replace('\\', "/");
    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".to_string());
    let base_ver = pkg_ver.split('-').next().unwrap_or("0.1.0");
    let mut nums = base_ver.split('.').map(|s| s.parse::<u32>().unwrap_or(0));
    let major = nums.next().unwrap_or(0);
    let minor = nums.next().unwrap_or(0);
    let patch = nums.next().unwrap_or(0);
    let file_flags = if pkg_ver.contains('-') { "0x2L" } else { "0x0L" };
    println!("cargo:rerun-if-changed=../../Cargo.toml");
    let rc_content = format!(
        r#"1 ICON "{ico_clean}"
1 VERSIONINFO
FILEVERSION {major},{minor},{patch},0
PRODUCTVERSION {major},{minor},{patch},0
FILEFLAGSMASK 0x3fL
FILEFLAGS {file_flags}
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "Garud"
            VALUE "FileDescription", "Garud System Monitor & Firewall Service"
            VALUE "FileVersion", "{pkg_ver}"
            VALUE "InternalName", "garud-daemon"
            VALUE "OriginalFilename", "garud-daemon.exe"
            VALUE "ProductName", "Garud"
            VALUE "ProductVersion", "{pkg_ver}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    );
    if let Err(err) = fs::write(&rc_file, rc_content) {
        println!("cargo:warning=failed to write garud_icon.rc: {err}");
        return;
    }

    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_env == "gnu" {
        let obj_file = out_dir.join("garud_icon.o");
        let status = Command::new("windres")
            .arg(&rc_file)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&obj_file)
            .status();
        if matches!(status, Ok(s) if s.success()) {
            println!("cargo:rustc-link-arg-bins={}", obj_file.display());
        } else {
            println!("cargo:warning=windres failed; skipping EXE icon embedding");
        }
        return;
    }

    let res_file = out_dir.join("garud_icon.res");
    if let Some(rc_exe) = find_windows_rc() {
        if compile_with_rc(&rc_exe, &rc_file, &res_file) {
            println!("cargo:rustc-link-arg-bins={}", res_file.display());
            return;
        }
    }
    if compile_with_rc(Path::new("rc.exe"), &rc_file, &res_file) {
        println!("cargo:rustc-link-arg-bins={}", res_file.display());
    } else {
        println!("cargo:warning=Windows SDK rc.exe not found; skipping EXE icon embedding");
    }
}

