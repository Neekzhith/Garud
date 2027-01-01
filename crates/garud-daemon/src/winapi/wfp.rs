//! Windows Filtering Platform wrapper for per-app filters.
//!
//! The engine session opens with `FWPM_SESSION_FLAG_DYNAMIC`, so every filter
//! this module adds is removed when the daemon exits (AGENTS.md Rule Set 1.3).
//! Filters sit at `FWPM_LAYER_ALE_AUTH_CONNECT_V4` and `_V6`, matched by the
//! app id blob from `FwpmGetAppIdFromFileName0`.

use std::ffi::c_void;
use std::ptr;

use core::mem::size_of;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
    FWPM_FILTER0, FWPM_FILTER_CONDITION0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0, FWPM_SUBLAYER_UNIVERSAL,
    FWPM_SESSION_FLAG_DYNAMIC, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB,
    FWP_BYTE_BLOB_TYPE, FWP_MATCH_EQUAL, FWP_UINT16, FWP_UINT8, FWP_V4_ADDR_AND_MASK,
    FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK, FWP_VALUE0, FWP_VALUE0_0,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
};

// RPC_C_AUTHN_WINNT: local engine authentication constant.
const RPC_C_AUTHN_WINNT: u32 = 10;

/// Connect layer for one address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    V4,
    V6,
}

/// Filter action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Permit,
    Block,
}

/// Extra remote condition of a filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteMatch {
    Any,
    Ipv4 { addr: u32, mask: u32 },
    Ipv6 { addr: [u8; 16], prefix: u8 },
    Port(u16),
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// One open dynamic WFP engine session. Closing it removes its filters.
pub struct WfpEngine {
    handle: HANDLE,
}

// SAFETY: the engine handle is an opaque OS handle. Every call that uses it is
// serialized by the Mutex<Firewall> in the service layer.
unsafe impl Send for WfpEngine {}

impl WfpEngine {
    /// Opens a dynamic session against the local Base Filtering Engine.
    pub fn open() -> Result<Self, String> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut handle: HANDLE = ptr::null_mut();
        // SAFETY: null server name selects the local engine; `session` is valid
        // for the call and `handle` is a valid out pointer.
        let status = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        };
        if status != 0 {
            return Err(format!("FwpmEngineOpen0 failed with error {status}"));
        }
        Ok(Self { handle })
    }

    /// Adds one filter matched by app id plus an optional remote condition.
    pub fn add_filter(
        &self,
        layer: Layer,
        action: Action,
        weight: u8,
        display_name: &str,
        app_path: &str,
        remote: RemoteMatch,
    ) -> Result<u64, String> {
        let path_wide = wide(app_path);
        let mut app_blob: *mut FWP_BYTE_BLOB = ptr::null_mut();
        // SAFETY: `path_wide` is NUL-terminated UTF-16; `app_blob` is an out pointer.
        let status = unsafe { FwpmGetAppIdFromFileName0(path_wide.as_ptr(), &mut app_blob) };
        if status != 0 || app_blob.is_null() {
            if !app_blob.is_null() {
                // SAFETY: the blob was returned by WFP and must be freed with it.
                unsafe {
                    FwpmFreeMemory0(&mut app_blob as *mut _ as *mut *mut c_void);
                }
            }
            return Err(format!(
                "FwpmGetAppIdFromFileName0 failed for `{app_path}` with error {status}"
            ));
        }

        // Storage for condition values that live until FwpmFilterAdd0 returns.
        let mut v4 = FWP_V4_ADDR_AND_MASK {
            addr: 0,
            mask: 0,
        };
        let mut v6 = FWP_V6_ADDR_AND_MASK {
            addr: [0u8; 16],
            prefixLength: 0,
        };

        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::with_capacity(2);
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_ALE_APP_ID,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_blob },
            },
        });

        match remote {
            RemoteMatch::Any => {}
            RemoteMatch::Ipv4 { addr, mask } => {
                v4.addr = addr;
                v4.mask = mask;
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V4_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 { v4AddrMask: &mut v4 },
                    },
                });
            }
            RemoteMatch::Ipv6 { addr, prefix } => {
                v6.addr = addr;
                v6.prefixLength = prefix;
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_ADDRESS,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_V6_ADDR_MASK,
                        Anonymous: FWP_CONDITION_VALUE0_0 { v6AddrMask: &mut v6 },
                    },
                });
            }
            RemoteMatch::Port(port) => {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_REMOTE_PORT,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: port },
                    },
                });
            }
        }

        let mut name_wide = wide(display_name);
        let layer_key = match layer {
            Layer::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Layer::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        };
        let action_type = match action {
            Action::Permit => FWP_ACTION_PERMIT,
            Action::Block => FWP_ACTION_BLOCK,
        };

        let filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name_wide.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            layerKey: layer_key,
            subLayerKey: FWPM_SUBLAYER_UNIVERSAL,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 { uint8: weight },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: action_type,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut filter_id: u64 = 0;
        // SAFETY: filter and all condition values are valid for the call; WFP
        // copies the data before returning.
        let status = unsafe {
            FwpmFilterAdd0(self.handle, &filter, ptr::null_mut(), &mut filter_id)
        };
        // Free the app id blob once, after the add call has copied it.
        // SAFETY: `app_blob` was allocated by WFP and is freed once here.
        unsafe {
            FwpmFreeMemory0(&mut app_blob as *mut _ as *mut *mut c_void);
        }
        if status != 0 {
            return Err(format!(
                "FwpmFilterAdd0 failed for `{app_path}` with error {status}"
            ));
        }
        Ok(filter_id)
    }

    /// Deletes one filter added by this session.
    pub fn delete_filter(&self, id: u64) -> Result<(), String> {
        // SAFETY: handle is live and id came from FwpmFilterAdd0 on this engine.
        let status = unsafe { FwpmFilterDeleteById0(self.handle, id) };
        if status != 0 {
            return Err(format!("FwpmFilterDeleteById0 failed with error {status}"));
        }
        Ok(())
    }
}

impl Drop for WfpEngine {
    fn drop(&mut self) {
        // SAFETY: closing the dynamic session removes every filter added here.
        unsafe {
            FwpmEngineClose0(self.handle);
        }
    }
}

// Keep the unused-import lint quiet for size_of, which documents the layout
// check performed by the bindings.
const _: usize = size_of::<FWPM_FILTER0>();
