//! Minimal Win32 `SetWindowSubclass` helper for Windows 11 Snap Layouts.
//!
//! Isolated in its own local crate so `garud-ui`, `core-ipc`, and `garud-cli`
//! retain `#![forbid(unsafe_code)]`.
//!
//! Handles:
//! - Ensuring `WS_MAXIMIZEBOX | WS_THICKFRAME` are present on the frameless HWND.
//! - `WM_NCHITTEST`: returning `HTMAXBUTTON` when the pointer lies inside the
//!   custom maximize button rect (converted from screen coords via `ScreenToClient`).
//! - `WM_NCMOUSEMOVE` / `WM_NCMOUSELEAVE` / `WM_MOUSEMOVE`: tracking hover state
//!   while passing messages through so Windows 11 opens the Snap Layouts flyout.
//! - `WM_NCLBUTTONDOWN` / `WM_NCLBUTTONDBLCLK`: swallowing clicks on `HTMAXBUTTON`
//!   to avoid the classic Win32 non-client button flash.
//! - `WM_NCLBUTTONUP`: toggling maximize/restore cleanly on `HTMAXBUTTON`.
//! - `WM_NCDESTROY`: removing the subclass and releasing the shared state `Arc`.

#![cfg(target_os = "windows")]

use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::ScreenToClient;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TME_NONCLIENT, TRACKMOUSEEVENT,
};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetWindowLongPtrW, IsZoomed, SetWindowLongPtrW, SetWindowPos, ShowWindow, GWL_STYLE,
    HTMAXBUTTON, SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SW_MAXIMIZE, SW_RESTORE,
    WM_CAPTURECHANGED, WM_MOUSEMOVE, WM_NCDESTROY, WM_NCHITTEST, WM_NCLBUTTONDBLCLK,
    WM_NCLBUTTONDOWN, WM_NCLBUTTONUP, WM_NCMOUSELEAVE, WM_NCMOUSEMOVE, WS_MAXIMIZEBOX,
    WS_THICKFRAME,
};

const SUBCLASS_ID: usize = 0x4741_5255_4431; // "GARUD1"

/// Client-area physical pixel rectangle `[left, top, right, bottom]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PixelRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl PixelRect {
    pub const fn contains(self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    pub const fn is_valid(self) -> bool {
        self.right > self.left && self.bottom > self.top
    }
}

struct SharedState {
    max_rect: Mutex<PixelRect>,
    max_hovered: AtomicBool,
    max_pressed: AtomicBool,
    tracking_nc_leave: AtomicBool,
    on_change: Box<dyn Fn() + Send + Sync>,
}

impl SharedState {
    fn hit_test_max(&self, client_x: i32, client_y: i32) -> bool {
        let Ok(rect) = self.max_rect.lock() else {
            return false;
        };
        rect.is_valid() && rect.contains(client_x, client_y)
    }

    fn set_hovered(&self, hovered: bool) {
        if self.max_hovered.swap(hovered, Ordering::AcqRel) != hovered {
            (self.on_change)();
        }
    }

    fn set_pressed(&self, pressed: bool) {
        if self.max_pressed.swap(pressed, Ordering::AcqRel) != pressed {
            (self.on_change)();
        }
    }

    fn take_pressed(&self) -> bool {
        let was = self.max_pressed.swap(false, Ordering::AcqRel);
        if was {
            (self.on_change)();
        }
        was
    }
}

/// Safe handle retained by `garud-ui` to update the custom maximize button hit rect
/// and query live hover/press state while Windows 11 owns `HTMAXBUTTON` input.
#[derive(Clone)]
pub struct SnapController {
    shared: Arc<SharedState>,
}

impl SnapController {
    /// Updates the maximize button rect in physical client-area pixels.
    pub fn set_max_button_rect(&self, rect: PixelRect) {
        if let Ok(mut guard) = self.shared.max_rect.lock() {
            *guard = rect;
        }
    }

    /// True while the pointer is hovering the custom maximize button (`HTMAXBUTTON`).
    pub fn is_max_hovered(&self) -> bool {
        self.shared.max_hovered.load(Ordering::Acquire)
    }

    /// True while the primary button is held down on the custom maximize button.
    pub fn is_max_pressed(&self) -> bool {
        self.shared.max_pressed.load(Ordering::Acquire)
    }
}

/// Attaches the Snap Layouts window subclass to `hwnd_raw` and ensures
/// `WS_MAXIMIZEBOX | WS_THICKFRAME` styles are set so Windows 11 offers Snap Layouts.
///
/// `on_change` is invoked only when hover or press state transitions so the UI
/// can trigger an immediate repaint without polling.
pub fn attach(
    hwnd_raw: isize,
    on_change: impl Fn() + Send + Sync + 'static,
) -> Option<SnapController> {
    if hwnd_raw == 0 {
        return None;
    }
    let hwnd = hwnd_raw as HWND;
    ensure_snap_styles(hwnd);

    let shared = Arc::new(SharedState {
        max_rect: Mutex::new(PixelRect::default()),
        max_hovered: AtomicBool::new(false),
        max_pressed: AtomicBool::new(false),
        tracking_nc_leave: AtomicBool::new(false),
        on_change: Box::new(on_change),
    });

    let raw_ptr = Arc::into_raw(Arc::clone(&shared)) as usize;
    // SAFETY: `hwnd` is the live top-level window handle provided by eframe/winit,
    // `subclass_proc` matches `SUBCLASSPROC`, and `raw_ptr` holds a dedicated `Arc`
    // reference released strictly in `WM_NCDESTROY` or immediately on failure below.
    let installed =
        unsafe { SetWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID, raw_ptr) };
    if installed == 0 {
        // SAFETY: `SetWindowSubclass` failed so it never took ownership of `raw_ptr`.
        unsafe {
            drop(Arc::from_raw(raw_ptr as *const SharedState));
        }
        return None;
    }

    Some(SnapController { shared })
}

fn ensure_snap_styles(hwnd: HWND) {
    let required = (WS_MAXIMIZEBOX | WS_THICKFRAME) as isize;
    // SAFETY: `hwnd` is a valid top-level window handle; reading/updating `GWL_STYLE`
    // only adds missing resize/maximize flags needed by Windows 11 Snap Layouts.
    unsafe {
        let style = GetWindowLongPtrW(hwnd, GWL_STYLE);
        if (style & required) != required {
            SetWindowLongPtrW(hwnd, GWL_STYLE, style | required);
            SetWindowPos(
                hwnd,
                ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
            );
        }
    }
}

fn register_nc_leave(hwnd: HWND, shared: &SharedState) {
    if shared.tracking_nc_leave.swap(true, Ordering::AcqRel) {
        return;
    }
    let mut tme = TRACKMOUSEEVENT {
        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
        dwFlags: TME_NONCLIENT | TME_LEAVE,
        hwndTrack: hwnd,
        dwHoverTime: 0,
    };
    // SAFETY: `tme` is a properly initialized stack struct with exact `cbSize`.
    let ok = unsafe { TrackMouseEvent(&mut tme) };
    if ok == 0 {
        shared.tracking_nc_leave.store(false, Ordering::Release);
    }
}

unsafe extern "system" fn subclass_proc(
    hwnd: HWND,
    umsg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _uid_subclass: usize,
    dw_ref_data: usize,
) -> LRESULT {
    if dw_ref_data == 0 {
        // SAFETY: forwards to the next proc when no ref data is present.
        return unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) };
    }
    // SAFETY: `dw_ref_data` was produced by `Arc::into_raw` in `attach` and stays
    // valid until `WM_NCDESTROY` removes the subclass and drops that `Arc`.
    let shared = unsafe { &*(dw_ref_data as *const SharedState) };

    match umsg {
        WM_NCHITTEST => {
            let mut pt = POINT {
                x: (lparam as i16) as i32,
                y: ((lparam >> 16) as i16) as i32,
            };
            // SAFETY: `hwnd` is live and `pt` is a valid stack `POINT`.
            if unsafe { ScreenToClient(hwnd, &mut pt) } != 0 && shared.hit_test_max(pt.x, pt.y) {
                return HTMAXBUTTON as LRESULT;
            }
        }
        WM_NCMOUSEMOVE => {
            if wparam as u32 == HTMAXBUTTON {
                shared.set_hovered(true);
                register_nc_leave(hwnd, shared);
            } else {
                shared.set_hovered(false);
            }
            // Do NOT swallow: Windows 11 uses this message to trigger Snap Layouts.
        }
        WM_NCMOUSELEAVE => {
            shared.tracking_nc_leave.store(false, Ordering::Release);
            shared.set_hovered(false);
            shared.set_pressed(false);
        }
        WM_MOUSEMOVE => {
            shared.set_hovered(false);
        }
        WM_CAPTURECHANGED => {
            shared.set_pressed(false);
        }
        WM_NCLBUTTONDOWN => {
            if wparam as u32 == HTMAXBUTTON {
                shared.set_pressed(true);
                return 0; // Swallow classic Win32 non-client button press flash.
            }
        }
        WM_NCLBUTTONDBLCLK => {
            if wparam as u32 == HTMAXBUTTON {
                return 0;
            }
        }
        WM_NCLBUTTONUP => {
            if wparam as u32 == HTMAXBUTTON {
                if shared.take_pressed() {
                    // SAFETY: `hwnd` is live; toggle between maximized and restored.
                    unsafe {
                        let cmd = if IsZoomed(hwnd) != 0 {
                            SW_RESTORE
                        } else {
                            SW_MAXIMIZE
                        };
                        ShowWindow(hwnd, cmd);
                    }
                }
                return 0;
            }
            shared.set_pressed(false);
        }
        WM_NCDESTROY => {
            // SAFETY: remove subclass first, then release the `Arc` owned by it.
            unsafe {
                RemoveWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID);
                let result = DefSubclassProc(hwnd, umsg, wparam, lparam);
                drop(Arc::from_raw(dw_ref_data as *const SharedState));
                return result;
            }
        }
        _ => {}
    }

    // SAFETY: forward all unhandled messages to the next window procedure.
    unsafe { DefSubclassProc(hwnd, umsg, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixel_rect_bounds_and_hit_test() {
        let r = PixelRect {
            left: 100,
            top: 8,
            right: 134,
            bottom: 36,
        };
        assert!(r.is_valid());
        assert!(r.contains(100, 8));
        assert!(r.contains(133, 35));
        assert!(!r.contains(134, 20));
        assert!(!r.contains(110, 36));
        assert!(!r.contains(99, 20));
        assert!(!PixelRect::default().is_valid());
    }

    #[test]
    fn shared_state_tracks_hover_press_and_notifies_only_on_change() {
        use std::sync::atomic::AtomicUsize;

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_cb = Arc::clone(&calls);
        let shared = SharedState {
            max_rect: Mutex::new(PixelRect {
                left: 10,
                top: 10,
                right: 44,
                bottom: 38,
            }),
            max_hovered: AtomicBool::new(false),
            max_pressed: AtomicBool::new(false),
            tracking_nc_leave: AtomicBool::new(false),
            on_change: Box::new(move || {
                calls_cb.fetch_add(1, Ordering::AcqRel);
            }),
        };

        assert!(shared.hit_test_max(20, 20));
        assert!(!shared.hit_test_max(5, 20));

        shared.set_hovered(true);
        shared.set_hovered(true); // No duplicate notify.
        assert_eq!(calls.load(Ordering::Acquire), 1);

        shared.set_pressed(true);
        assert_eq!(calls.load(Ordering::Acquire), 2);
        assert!(shared.take_pressed());
        assert!(!shared.take_pressed()); // Already cleared.
        assert_eq!(calls.load(Ordering::Acquire), 3);

        shared.set_hovered(false);
        assert_eq!(calls.load(Ordering::Acquire), 4);
    }

    #[test]
    fn attach_zero_hwnd_returns_none() {
        assert!(attach(0, || {}).is_none());
    }
}

