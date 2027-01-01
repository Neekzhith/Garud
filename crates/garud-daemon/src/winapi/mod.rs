//! Windows FFI boundary for `garud-daemon`.
//!
//! Every `unsafe` block of this crate lives in a module under this folder.

pub mod authenticode;
pub mod autoperf;
pub mod dirwatch;
pub mod disk_etw;
pub mod disk_temp;
pub mod etw;
pub mod gpu;
pub mod handles;
pub mod icons;
pub mod inspect;
pub mod net_etw;
pub mod pe;
pub mod pipe;
pub mod power;
pub mod process;
pub mod registry;
pub mod regwatch;
pub mod sampler;
pub mod scm;
pub mod services_map;
pub mod sockets;
pub mod wfp;

use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetAsyncKeyState, VK_LSHIFT};

/// `true` when Left Shift is held down at startup.
///
/// Rule Set 1.3: the daemon then starts in passive bypass mode.
pub fn left_shift_held() -> bool {
    // SAFETY: GetAsyncKeyState takes a virtual-key code and touches no memory.
    let state = unsafe { GetAsyncKeyState(VK_LSHIFT as i32) };
    (state as u16 & 0x8000) != 0
}
