//! Authenticode signature check through `WinVerifyTrust`.
//!
//! Revocation checks and network retrieval are disabled, so the check never
//! contacts a server (Rule Set 1.1: no data leaves the machine).

use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use core_ipc::SignatureStatus;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
    CryptCATAdminCalcHashFromFileHandle, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertFreeCertificateContext, CertGetNameStringW,
    CryptQueryObject, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
    CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY,
    CERT_QUERY_OBJECT_FILE,
};
use windows_sys::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

/// Signature result for one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub status: SignatureStatus,
    pub publisher: Option<String>,
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Verifies the Authenticode signature of `path`.
pub fn verify_file(path: &str) -> SignatureInfo {
    if path.is_empty() || !std::path::Path::new(path).is_file() {
        return SignatureInfo {
            status: SignatureStatus::Invalid,
            publisher: None,
        };
    }

    let path_wide = wide(path);
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path_wide.as_ptr(),
        hFile: ptr::null_mut(),
        pgKnownSubject: ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    // SAFETY: the argument pointers stay valid for the call; the action GUID is a local copy.
    let status = unsafe {
        WinVerifyTrust(
            ptr::null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };

    // Release the state data allocated by the verify call.
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: same valid pointers as above; only the state action changed.
    unsafe {
        WinVerifyTrust(
            ptr::null_mut(),
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        );
    }

    if status == 0 {
        let publisher = signer_name(&path_wide, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED);
        SignatureInfo {
            status: SignatureStatus::Verified,
            publisher,
        }
    } else if matches!(
        status as u32,
        0x800B_0100 | 0x800B_0003 | 0x800B_0001
    ) {
        // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN.
        // Fall back to Windows catalog signatures (used by inbox Windows binaries).
        if let Some(info) = verify_catalog_signature(path, &path_wide) {
            return info;
        }
        SignatureInfo {
            status: SignatureStatus::Unsigned,
            publisher: None,
        }
    } else {
        SignatureInfo {
            status: SignatureStatus::Invalid,
            publisher: None,
        }
    }
}

fn verify_catalog_signature(path: &str, path_wide: &[u16]) -> Option<SignatureInfo> {
    let file = std::fs::File::open(path).ok()?;
    let file_handle: HANDLE = file.as_raw_handle().cast();
    // Try SHA-256 first (Windows 10/11 catalogs), then legacy SHA-1.
    verify_catalog_with_alg(file_handle, path_wide, true)
        .or_else(|| verify_catalog_with_alg(file_handle, path_wide, false))
}

fn verify_catalog_with_alg(
    file_handle: HANDLE,
    path_wide: &[u16],
    sha256: bool,
) -> Option<SignatureInfo> {
    let mut cat_admin: isize = 0;
    let acquired = if sha256 {
        let alg = wide("SHA256");
        // SAFETY: valid out pointer, null subsystem uses default catalog DB, `alg` is NUL-terminated.
        unsafe { CryptCATAdminAcquireContext2(&mut cat_admin, ptr::null(), alg.as_ptr(), ptr::null(), 0) }
    } else {
        // SAFETY: valid out pointer, null subsystem uses default catalog DB.
        unsafe { CryptCATAdminAcquireContext(&mut cat_admin, ptr::null(), 0) }
    };
    if acquired == 0 || cat_admin == 0 {
        return None;
    }

    let result = check_catalogs_for_admin(cat_admin, file_handle, path_wide, sha256);

    // SAFETY: `cat_admin` was acquired above and is released once.
    unsafe {
        CryptCATAdminReleaseContext(cat_admin, 0);
    }
    result
}

fn check_catalogs_for_admin(
    cat_admin: isize,
    file_handle: HANDLE,
    path_wide: &[u16],
    sha256: bool,
) -> Option<SignatureInfo> {
    let mut hash_len: u32 = 0;
    let _ = if sha256 {
        // SAFETY: probing required hash size with null buffer.
        unsafe { CryptCATAdminCalcHashFromFileHandle2(cat_admin, file_handle, &mut hash_len, ptr::null_mut(), 0) }
    } else {
        // SAFETY: probing required hash size with null buffer.
        unsafe { CryptCATAdminCalcHashFromFileHandle(file_handle, &mut hash_len, ptr::null_mut(), 0) }
    };
    if hash_len == 0 || hash_len > 1024 {
        return None;
    }
    let mut hash = vec![0u8; hash_len as usize];
    let ok = if sha256 {
        // SAFETY: `hash` holds `hash_len` writable bytes; `file_handle` is live.
        unsafe { CryptCATAdminCalcHashFromFileHandle2(cat_admin, file_handle, &mut hash_len, hash.as_mut_ptr(), 0) }
    } else {
        // SAFETY: `hash` holds `hash_len` writable bytes; `file_handle` is live.
        unsafe { CryptCATAdminCalcHashFromFileHandle(file_handle, &mut hash_len, hash.as_mut_ptr(), 0) }
    };
    if ok == 0 || hash_len == 0 {
        return None;
    }
    hash.truncate(hash_len as usize);

    let mut member_tag = String::with_capacity(hash.len() * 2);
    for byte in &hash {
        use std::fmt::Write;
        let _ = write!(member_tag, "{byte:02X}");
    }
    let member_tag_wide = wide(&member_tag);

    let mut prev_cat: isize = 0;
    loop {
        // SAFETY: `cat_admin` and `hash` are valid; `prev_cat` tracks enumeration state.
        let cat_ctx = unsafe {
            CryptCATAdminEnumCatalogFromHash(
                cat_admin,
                hash.as_ptr(),
                hash.len() as u32,
                0,
                &mut prev_cat,
            )
        };
        if cat_ctx == 0 {
            return None;
        }
        prev_cat = cat_ctx;

        let mut cat_info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0u16; 260],
        };
        // SAFETY: `cat_ctx` is live; `cat_info` has `cbStruct` set.
        let got_info = unsafe { CryptCATCatalogInfoFromContext(cat_ctx, &mut cat_info, 0) };
        if got_info != 0 {
            let mut wtc = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                dwCatalogVersion: 0,
                pcwszCatalogFilePath: cat_info.wszCatalogFile.as_ptr(),
                pcwszMemberTag: member_tag_wide.as_ptr(),
                pcwszMemberFilePath: path_wide.as_ptr(),
                hMemberFile: file_handle,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                pcCatalogContext: ptr::null_mut(),
                hCatAdmin: cat_admin,
            };
            let mut data = WINTRUST_DATA {
                cbStruct: size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_CATALOG,
                Anonymous: WINTRUST_DATA_0 {
                    pCatalog: &mut wtc,
                },
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
                ..Default::default()
            };
            let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            // SAFETY: pointers in `data` and `wtc` stay alive across verify and close.
            let status = unsafe {
                WinVerifyTrust(
                    ptr::null_mut(),
                    &mut action,
                    (&mut data as *mut WINTRUST_DATA).cast(),
                )
            };
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            // SAFETY: same valid pointers as above.
            unsafe {
                WinVerifyTrust(
                    ptr::null_mut(),
                    &mut action,
                    (&mut data as *mut WINTRUST_DATA).cast(),
                );
            }
            if status == 0 {
                let nul_pos = cat_info
                    .wszCatalogFile
                    .iter()
                    .position(|ch| *ch == 0)
                    .unwrap_or(cat_info.wszCatalogFile.len() - 1);
                let cat_wide = &cat_info.wszCatalogFile[..=nul_pos];
                let publisher = signer_name(cat_wide, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED);
                // SAFETY: `cat_ctx` is released once before returning.
                unsafe {
                    CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
                }
                return Some(SignatureInfo {
                    status: SignatureStatus::Verified,
                    publisher,
                });
            }
        }
        // SAFETY: `cat_ctx` is released when moving to the next matching catalog.
        unsafe {
            CryptCATAdminReleaseCatalogContext(cat_admin, cat_ctx, 0);
        }
    }
}

fn signer_name(path_wide: &[u16], content_flag: u32) -> Option<String> {
    let mut store = ptr::null_mut();
    // SAFETY: `path_wide` is NUL-terminated UTF-16; `store` is a valid out pointer.
    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            path_wide.as_ptr().cast(),
            content_flag,
            CERT_QUERY_FORMAT_FLAG_BINARY,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut store,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if ok == 0 || store.is_null() {
        return None;
    }

    // SAFETY: `store` is a live certificate store handle.
    let cert = unsafe { CertEnumCertificatesInStore(store, ptr::null()) };
    let mut name = None;
    if !cert.is_null() {
        // SAFETY: `cert` is a valid certificate context; a null buffer asks for the size.
        let needed = unsafe {
            CertGetNameStringW(
                cert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                ptr::null(),
                ptr::null_mut(),
                0,
            )
        };
        if needed > 1 {
            let mut buffer = vec![0u16; needed as usize];
            // SAFETY: `buffer` has room for `needed` UTF-16 units.
            let written = unsafe {
                CertGetNameStringW(
                    cert,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                    0,
                    ptr::null(),
                    buffer.as_mut_ptr(),
                    needed,
                )
            };
            if written > 1 {
                name = Some(String::from_utf16_lossy(&buffer[..(written - 1) as usize]));
            }
        }
        // SAFETY: `cert` came from CertEnumCertificatesInStore and is freed once.
        unsafe {
            CertFreeCertificateContext(cert);
        }
    }

    // SAFETY: `store` came from CryptQueryObject and is closed once.
    unsafe {
        CertCloseStore(store, 0);
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_file_reports_unsigned() {
        let path = std::env::temp_dir().join("garud_unsigned_test.txt");
        std::fs::write(&path, b"not a signed binary").expect("write temp file");
        let info = verify_file(&path.to_string_lossy());
        assert_eq!(info.status, SignatureStatus::Unsigned);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn signed_windows_binary_reports_verified_with_publisher() {
        let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        else {
            return;
        };
        let path = std::path::PathBuf::from(root)
            .join("System32")
            .join("kernel32.dll");
        let info = verify_file(&path.to_string_lossy());
        assert_eq!(info.status, SignatureStatus::Verified);
        assert!(info.publisher.is_some(), "signed file must have a publisher name");
    }

    #[test]
    fn catalog_signed_windows_binaries_report_verified_microsoft() {
        let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        else {
            return;
        };
        let sys32 = std::path::PathBuf::from(root).join("System32");
        for rel in [
            r"conhost.exe",
            r"cmd.exe",
            r"WindowsPowerShell\v1.0\powershell.exe",
        ] {
            let path = sys32.join(rel);
            let info = verify_file(&path.to_string_lossy());
            assert_eq!(
                info.status,
                SignatureStatus::Verified,
                "expected catalog-signed {rel} to verify"
            );
            let pub_name = info.publisher.unwrap_or_default();
            assert!(
                pub_name.contains("Microsoft Windows"),
                "expected Microsoft Windows publisher for {rel}, got {pub_name:?}"
            );
        }
    }
}
