//! Custom borderless, always-on-top, DPI-aware floating desktop alert popup.
//!
//! Bypasses Windows Notifications and Windows Do Not Disturb entirely by
//! rendering directly on an independent Win32 layered tool window owned by the
//! `garud-tray` helper thread.

use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;

use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreatePen,
    CreateRoundRectRgn, CreateSolidBrush, DeleteDC, DeleteObject, DrawTextW, EndPaint, FillRect,
    GetDeviceCaps, GetMonitorInfoW, InvalidateRect, MonitorFromPoint, RoundRect, SelectObject,
    SetBkMode, SetTextColor, SetWindowRgn, CLEARTYPE_QUALITY, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT,
    DT_NOPREFIX, DT_SINGLELINE, DT_TOP, DT_VCENTER, DT_WORDBREAK, HGDIOBJ, LOGPIXELSY,
    MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT, PS_SOLID, SRCCOPY, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::GetDpiForSystem;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT,
};
use windows_sys::Win32::UI::Shell::{
    SHQueryUserNotificationState, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DrawIconEx, GetCursorPos, GetWindowLongPtrW,
    KillTimer, RegisterClassW, SetLayeredWindowAttributes, SetTimer, SetWindowLongPtrW,
    SetWindowPos, SystemParametersInfoW, CREATESTRUCTW, DI_NORMAL, GWLP_USERDATA, HICON,
    HWND_TOPMOST, LWA_ALPHA, MA_NOACTIVATE, SPI_GETWORKAREA, SWP_HIDEWINDOW, SWP_NOACTIVATE,
    SWP_SHOWWINDOW, WM_ERASEBKGND, WM_LBUTTONUP, WM_MBUTTONUP, WM_MOUSEACTIVATE, WM_MOUSEMOVE,
    WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_TIMER, WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
};

#[link(name = "shcore")]
unsafe extern "system" {
    fn GetDpiForMonitor(
        hmonitor: *mut c_void,
        dpi_type: i32,
        dpi_x: *mut u32,
        dpi_y: *mut u32,
    ) -> i32;
}

use crate::{to_wide_nul, BannerSeverity, TrayBanner};

const WM_MOUSELEAVE: u32 = 0x02A3;

const POPUP_CLASS_NAME: &str = "GarudAlertPopupWindow";
const TIMER_TICK_ID: usize = 1;
const TICK_INTERVAL_MS: u32 = 50;
const FADE_STEP_ALPHA: i16 = 38;
const MAX_ALPHA: u8 = 248;

const LOGICAL_W: i32 = 352;
const LOGICAL_H_MIN: i32 = 88;
const LOGICAL_MARGIN: i32 = 14;
const LOGICAL_RADIUS: i32 = 12;
const LOGICAL_STRIPE_W: i32 = 4;
const LOGICAL_ICON_SZ: i32 = 28;
const LOGICAL_CLOSE_SZ: i32 = 24;

/// Theme colors passed from `garud-ui` so the floating popup matches Light,
/// Dark, System, and custom-accent presets seamlessly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopupTheme {
    pub bg: (u8, u8, u8),
    pub border: (u8, u8, u8),
    pub text: (u8, u8, u8),
    pub text_secondary: (u8, u8, u8),
    pub accent: (u8, u8, u8),
    pub warn: (u8, u8, u8),
    pub danger: (u8, u8, u8),
    pub hover_bg: (u8, u8, u8),
    pub is_dark: bool,
}

impl Default for PopupTheme {
    fn default() -> Self {
        Self {
            bg: (0x13, 0x18, 0x22),
            border: (0x2A, 0x35, 0x48),
            text: (0xEC, 0xF1, 0xF8),
            text_secondary: (0x9A, 0xA6, 0xB8),
            accent: (0x38, 0xBD, 0xF8),
            warn: (0xF5, 0x9E, 0x0B),
            danger: (0xF8, 0x71, 0x71),
            hover_bg: (0x22, 0x2B, 0x3A),
            is_dark: true,
        }
    }
}

/// Screen corner where the floating alert popup anchors near the work area.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PopupCorner {
    TopLeft,
    TopRight,
    BottomLeft,
    #[default]
    BottomRight,
}

/// Visual configuration synced from `garud-ui` into the popup window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PopupConfig {
    pub theme: PopupTheme,
    pub corner: PopupCorner,
    /// Auto-dismiss duration in milliseconds (`0` = stay until manually closed).
    pub duration_ms: u32,
}

impl Default for PopupConfig {
    fn default() -> Self {
        Self {
            theme: PopupTheme::default(),
            corner: PopupCorner::BottomRight,
            duration_ms: 5_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FadePhase {
    Hidden,
    FadingIn,
    Visible,
    FadingOut,
}

pub(crate) enum PopupAction {
    None,
    Dismissed,
}

pub(crate) struct PopupCallbacks {
    pub on_click_open: Box<dyn Fn() + Send + Sync>,
    pub on_dismissed: Box<dyn Fn() + Send + Sync>,
}

/// Thread-local state attached to the popup HWND (`GWLP_USERDATA`).
struct PopupInner {
    hwnd: HWND,
    app_icon: HICON,
    config: PopupConfig,
    banner: Option<TrayBanner>,
    extra_queued: usize,
    phase: FadePhase,
    alpha: u8,
    hovered: bool,
    close_hovered: bool,
    tracking_leave: bool,
    elapsed_ms: u32,
    width: i32,
    height: i32,
    dpi_scale: f32,
    close_rect: RECT,
    callbacks: PopupCallbacks,
}

pub(crate) struct AlertPopup {
    hwnd: HWND,
}

#[inline]
fn colorref(rgb: (u8, u8, u8)) -> COLORREF {
    u32::from(rgb.0) | (u32::from(rgb.1) << 8) | (u32::from(rgb.2) << 16)
}

#[inline]
fn scale_px(logical: i32, scale: f32) -> i32 {
    ((logical as f32) * scale).round().max(1.0) as i32
}

/// Computes the popup's top-left screen position anchored cleanly inside the
/// Windows work area (so it sits beside the taskbar rather than behind it).
pub fn compute_popup_origin(
    work: (i32, i32, i32, i32),
    win_w: i32,
    win_h: i32,
    margin: i32,
    corner: PopupCorner,
) -> (i32, i32) {
    let (wl, wt, wr, wb) = work;
    let x = match corner {
        PopupCorner::TopLeft | PopupCorner::BottomLeft => wl + margin,
        PopupCorner::TopRight | PopupCorner::BottomRight => (wr - win_w - margin).max(wl),
    };
    let y = match corner {
        PopupCorner::TopLeft | PopupCorner::TopRight => wt + margin,
        PopupCorner::BottomLeft | PopupCorner::BottomRight => (wb - win_h - margin).max(wt),
    };
    (x, y)
}

/// Returns `true` when a fullscreen D3D app/game or presentation mode is active.
/// Intentionally ignores `QUNS_QUIET_TIME` (Windows Do Not Disturb).
pub fn is_fullscreen_busy() -> bool {
    let mut state: i32 = 0;
    // SAFETY: `SHQueryUserNotificationState` writes a single `i32` enum value.
    let hr = unsafe { SHQueryUserNotificationState(&mut state) };
    if hr < 0 {
        return false;
    }
    state == QUNS_RUNNING_D3D_FULL_SCREEN || state == QUNS_PRESENTATION_MODE
}

fn severity_color(theme: &PopupTheme, severity: BannerSeverity) -> (u8, u8, u8) {
    match severity {
        BannerSeverity::Info => theme.accent,
        BannerSeverity::Warning => theme.warn,
        BannerSeverity::Error => theme.danger,
    }
}

/// Queries `(work_area, dpi_scale)` for the monitor containing the cursor,
/// falling back cleanly to primary work area and system DPI if unavailable.
fn query_target_monitor() -> ((i32, i32, i32, i32), f32) {
    let mut pt = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
    // SAFETY: queries current cursor coordinates in virtual desktop space.
    unsafe {
        GetCursorPos(&mut pt);
    }
    // SAFETY: finds nearest monitor for `pt` (handles mixed-DPI multi-monitor & TVs).
    let hmon = unsafe { MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST) };
    let work = if !hmon.is_null() {
        let mut info: MONITORINFO = unsafe { std::mem::zeroed() };
        info.cbSize = size_of::<MONITORINFO>() as u32;
        if unsafe { GetMonitorInfoW(hmon, &mut info) } != 0 {
            let r = info.rcWork;
            (r.left, r.top, r.right, r.bottom)
        } else {
            query_work_area()
        }
    } else {
        query_work_area()
    };

    let mut dpi_x: u32 = 0;
    let mut dpi_y: u32 = 0;
    // MDT_EFFECTIVE_DPI == 0
    let scale = if !hmon.is_null()
        && unsafe { GetDpiForMonitor(hmon, 0, &mut dpi_x, &mut dpi_y) } == 0
        && dpi_y > 0
    {
        (dpi_y as f32 / 96.0).clamp(1.0, 3.0)
    } else {
        let sys_dpi = unsafe { GetDpiForSystem() };
        if sys_dpi > 0 {
            (sys_dpi as f32 / 96.0).clamp(1.0, 3.0)
        } else {
            query_dpi_scale(ptr::null_mut())
        }
    };
    (work, scale)
}

fn query_dpi_scale(hwnd: HWND) -> f32 {
    unsafe {
        let hdc = CreateCompatibleDC(ptr::null_mut());
        if hdc.is_null() {
            return 1.0;
        }
        let dpi = GetDeviceCaps(hdc, LOGPIXELSY as i32);
        DeleteDC(hdc);
        let _ = hwnd;
        if dpi > 0 {
            (dpi as f32 / 96.0).clamp(1.0, 3.0)
        } else {
            1.0
        }
    }
}

fn query_work_area() -> (i32, i32, i32, i32) {
    let mut r = RECT {
        left: 0,
        top: 0,
        right: 1280,
        bottom: 720,
    };
    // SAFETY: `SPI_GETWORKAREA` populates `RECT` with primary monitor bounds excluding taskbar.
    let ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            (&mut r as *mut RECT).cast::<c_void>(),
            0,
        )
    };
    if ok != 0 {
        (r.left, r.top, r.right, r.bottom)
    } else {
        (0, 0, 1280, 720)
    }
}

fn pt_in_rect(r: &RECT, x: i32, y: i32) -> bool {
    x >= r.left && x < r.right && y >= r.top && y < r.bottom
}

fn make_font(height_px: i32, weight: i32) -> *mut c_void {
    let face = to_wide_nul("Segoe UI");
    // SAFETY: NUL-terminated font face name with ClearType quality.
    unsafe {
        CreateFontW(
            -height_px.max(9),
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            CLEARTYPE_QUALITY as u32,
            0,
            face.as_ptr(),
        )
    }
}

impl PopupInner {
    fn layout(&mut self) {
        let (_work, scale) = query_target_monitor();
        self.dpi_scale = scale;
        let s = self.dpi_scale;
        self.width = scale_px(LOGICAL_W, s);
        let body_len = self
            .banner
            .as_ref()
            .map(|b| b.body.chars().count())
            .unwrap_or(0);
        let logical_h = if body_len > 54 {
            LOGICAL_H_MIN + 18
        } else {
            LOGICAL_H_MIN
        };
        self.height = scale_px(logical_h, s);

        let pad_r = scale_px(10, s);
        let pad_t = scale_px(10, s);
        let close_sz = scale_px(LOGICAL_CLOSE_SZ, s);
        self.close_rect = RECT {
            left: self.width - pad_r - close_sz,
            top: pad_t,
            right: self.width - pad_r,
            bottom: pad_t + close_sz,
        };
    }

    fn position_and_show(&self) {
        let (work, s) = query_target_monitor();
        let margin = scale_px(LOGICAL_MARGIN, s);
        let (x, y) = compute_popup_origin(work, self.width, self.height, margin, self.config.corner);
        let r = scale_px(LOGICAL_RADIUS, s);
        // SAFETY: updates region, layered alpha, and topmost non-activating position.
        unsafe {
            let rgn = CreateRoundRectRgn(0, 0, self.width + 1, self.height + 1, r * 2, r * 2);
            if !rgn.is_null() {
                // System owns `rgn` when `SetWindowRgn` succeeds.
                if SetWindowRgn(self.hwnd, rgn, 1) == 0 {
                    DeleteObject(rgn as _);
                }
            }
            SetLayeredWindowAttributes(self.hwnd, 0, self.alpha, LWA_ALPHA);
            SetWindowPos(
                self.hwnd,
                HWND_TOPMOST,
                x,
                y,
                self.width,
                self.height,
                SWP_NOACTIVATE | SWP_SHOWWINDOW,
            );
            InvalidateRect(self.hwnd, ptr::null(), 0);
        }
    }

    fn hide_now(&mut self) {
        self.phase = FadePhase::Hidden;
        self.alpha = 0;
        self.hovered = false;
        self.close_hovered = false;
        self.tracking_leave = false;
        self.elapsed_ms = 0;
        // SAFETY: stops timer and hides popup cleanly without activating anything.
        unsafe {
            KillTimer(self.hwnd, TIMER_TICK_ID);
            SetWindowPos(
                self.hwnd,
                HWND_TOPMOST,
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_HIDEWINDOW,
            );
        }
    }

    fn show_banner(&mut self, banner: TrayBanner, extra_queued: usize) {
        self.banner = Some(banner);
        self.extra_queued = extra_queued;
        self.elapsed_ms = 0;
        self.layout();
        if self.phase == FadePhase::Hidden || self.phase == FadePhase::FadingOut {
            self.phase = FadePhase::FadingIn;
            if self.alpha == 0 {
                self.alpha = 18;
            }
        }
        self.position_and_show();
        // SAFETY: starts the 50 ms animation / auto-dismiss tick timer.
        unsafe {
            SetTimer(self.hwnd, TIMER_TICK_ID, TICK_INTERVAL_MS, None);
        }
    }

    fn on_tick(&mut self) -> PopupAction {
        match self.phase {
            FadePhase::Hidden => PopupAction::None,
            FadePhase::FadingIn => {
                let next = (self.alpha as i16 + FADE_STEP_ALPHA).min(MAX_ALPHA as i16) as u8;
                self.alpha = next;
                unsafe {
                    SetLayeredWindowAttributes(self.hwnd, 0, self.alpha, LWA_ALPHA);
                }
                if self.alpha >= MAX_ALPHA {
                    self.phase = FadePhase::Visible;
                }
                PopupAction::None
            }
            FadePhase::Visible => {
                if self.config.duration_ms > 0 && !self.hovered {
                    self.elapsed_ms = self.elapsed_ms.saturating_add(TICK_INTERVAL_MS);
                    unsafe {
                        InvalidateRect(self.hwnd, ptr::null(), 0);
                    }
                    if self.elapsed_ms >= self.config.duration_ms {
                        self.phase = FadePhase::FadingOut;
                    }
                }
                PopupAction::None
            }
            FadePhase::FadingOut => {
                let next = (self.alpha as i16 - FADE_STEP_ALPHA).max(0) as u8;
                self.alpha = next;
                unsafe {
                    SetLayeredWindowAttributes(self.hwnd, 0, self.alpha, LWA_ALPHA);
                }
                if self.alpha == 0 {
                    self.hide_now();
                    return PopupAction::Dismissed;
                }
                PopupAction::None
            }
        }
    }

    fn paint(&self, hdc: *mut c_void) {
        let Some(ref banner) = self.banner else {
            return;
        };
        let w = self.width;
        let h = self.height;
        let s = self.dpi_scale;
        let theme = &self.config.theme;
        let accent = severity_color(theme, banner.severity);

        // SAFETY: double-buffered GDI rendering into a compatible memory DC.
        unsafe {
            let mem_dc = CreateCompatibleDC(hdc);
            if mem_dc.is_null() {
                return;
            }
            let bmp = CreateCompatibleBitmap(hdc, w, h);
            if bmp.is_null() {
                DeleteDC(mem_dc);
                return;
            }
            let old_bmp = SelectObject(mem_dc, bmp as HGDIOBJ);

            // Outer background fill + crisp rounded border.
            let bg_brush = CreateSolidBrush(colorref(theme.bg));
            let full_rect = RECT {
                left: 0,
                top: 0,
                right: w,
                bottom: h,
            };
            FillRect(mem_dc, &full_rect, bg_brush);
            let border_pen = CreatePen(PS_SOLID, 1, colorref(theme.border));
            let old_pen = SelectObject(mem_dc, border_pen as HGDIOBJ);
            let old_brush = SelectObject(mem_dc, bg_brush as HGDIOBJ);
            let r = scale_px(LOGICAL_RADIUS, s);
            RoundRect(mem_dc, 0, 0, w, h, r * 2, r * 2);
            SelectObject(mem_dc, old_brush);
            SelectObject(mem_dc, old_pen);
            DeleteObject(border_pen as _);
            DeleteObject(bg_brush as _);

            // Left severity stripe.
            let stripe_w = scale_px(LOGICAL_STRIPE_W, s);
            let stripe_rect = RECT {
                left: 0,
                top: 0,
                right: stripe_w,
                bottom: h,
            };
            let accent_brush = CreateSolidBrush(colorref(accent));
            FillRect(mem_dc, &stripe_rect, accent_brush);

            // App icon.
            let icon_sz = scale_px(LOGICAL_ICON_SZ, s);
            let icon_x = stripe_w + scale_px(12, s);
            let icon_y = (h - icon_sz) / 2 - scale_px(1, s);
            if !self.app_icon.is_null() {
                DrawIconEx(
                    mem_dc,
                    icon_x,
                    icon_y,
                    self.app_icon,
                    icon_sz,
                    icon_sz,
                    0,
                    ptr::null_mut(),
                    DI_NORMAL,
                );
            }

            // Close button hover highlight + glyph.
            if self.close_hovered {
                let h_brush = CreateSolidBrush(colorref(theme.hover_bg));
                let h_pen = CreatePen(PS_SOLID, 1, colorref(theme.border));
                let op = SelectObject(mem_dc, h_pen as HGDIOBJ);
                let ob = SelectObject(mem_dc, h_brush as HGDIOBJ);
                let cr = scale_px(6, s);
                RoundRect(
                    mem_dc,
                    self.close_rect.left,
                    self.close_rect.top,
                    self.close_rect.right,
                    self.close_rect.bottom,
                    cr * 2,
                    cr * 2,
                );
                SelectObject(mem_dc, ob);
                SelectObject(mem_dc, op);
                DeleteObject(h_pen as _);
                DeleteObject(h_brush as _);
            }

            SetBkMode(mem_dc, TRANSPARENT as i32);

            let title_font = make_font(scale_px(14, s), 600);
            let body_font = make_font(scale_px(12, s), 400);
            let badge_font = make_font(scale_px(11, s), 600);

            let old_font = SelectObject(mem_dc, title_font as HGDIOBJ);
            SetTextColor(
                mem_dc,
                colorref(if self.close_hovered {
                    theme.text
                } else {
                    theme.text_secondary
                }),
            );
            let close_w = to_wide_nul("×");
            let mut close_rc = self.close_rect;
            DrawTextW(
                mem_dc,
                close_w.as_ptr(),
                -1,
                &mut close_rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );

            // Title text (plus subtle "+N" badge if more alerts are waiting).
            let text_left = icon_x + icon_sz + scale_px(11, s);
            let mut title_right = self.close_rect.left - scale_px(6, s);
            if self.extra_queued > 0 {
                let badge_txt = format!("+{}", self.extra_queued);
                let badge_w_px = scale_px(26 + (badge_txt.len().saturating_sub(2) as i32) * 7, s);
                let badge_h_px = scale_px(18, s);
                let badge_rc = RECT {
                    left: title_right - badge_w_px,
                    top: scale_px(14, s),
                    right: title_right,
                    bottom: scale_px(14, s) + badge_h_px,
                };
                let b_brush = CreateSolidBrush(colorref(theme.hover_bg));
                let b_pen = CreatePen(PS_SOLID, 1, colorref(accent));
                let op = SelectObject(mem_dc, b_pen as HGDIOBJ);
                let ob = SelectObject(mem_dc, b_brush as HGDIOBJ);
                let br = scale_px(9, s);
                RoundRect(
                    mem_dc,
                    badge_rc.left,
                    badge_rc.top,
                    badge_rc.right,
                    badge_rc.bottom,
                    br * 2,
                    br * 2,
                );
                SelectObject(mem_dc, ob);
                SelectObject(mem_dc, op);
                DeleteObject(b_pen as _);
                DeleteObject(b_brush as _);

                SelectObject(mem_dc, badge_font as HGDIOBJ);
                SetTextColor(mem_dc, colorref(accent));
                let badge_wide = to_wide_nul(&badge_txt);
                let mut brc = badge_rc;
                DrawTextW(
                    mem_dc,
                    badge_wide.as_ptr(),
                    -1,
                    &mut brc,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
                title_right = badge_rc.left - scale_px(6, s);
            }

            SelectObject(mem_dc, title_font as HGDIOBJ);
            SetTextColor(mem_dc, colorref(theme.text));
            let title_wide = to_wide_nul(&banner.title);
            let mut title_rc = RECT {
                left: text_left,
                top: scale_px(12, s),
                right: title_right.max(text_left + 10),
                bottom: scale_px(36, s),
            };
            DrawTextW(
                mem_dc,
                title_wide.as_ptr(),
                -1,
                &mut title_rc,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS | DT_NOPREFIX,
            );

            // Body text (up to 2 crisp wrapped lines).
            SelectObject(mem_dc, body_font as HGDIOBJ);
            SetTextColor(mem_dc, colorref(theme.text_secondary));
            let body_wide = to_wide_nul(&banner.body);
            let mut body_rc = RECT {
                left: text_left,
                top: scale_px(36, s),
                right: w - scale_px(14, s),
                bottom: h - scale_px(10, s),
            };
            DrawTextW(
                mem_dc,
                body_wide.as_ptr(),
                -1,
                &mut body_rc,
                DT_LEFT | DT_TOP | DT_WORDBREAK | DT_END_ELLIPSIS | DT_NOPREFIX,
            );

            SelectObject(mem_dc, old_font);
            DeleteObject(title_font as _);
            DeleteObject(body_font as _);
            DeleteObject(badge_font as _);

            // Bottom auto-dismiss progress bar (pauses while hovered).
            if self.config.duration_ms > 0 {
                let frac = (1.0 - self.elapsed_ms as f32 / self.config.duration_ms as f32)
                    .clamp(0.0, 1.0);
                let bar_h = scale_px(3, s);
                let track_w = (w - stripe_w).max(1);
                let filled_w = ((track_w as f32) * frac).round() as i32;
                let prog_rect = RECT {
                    left: stripe_w,
                    top: h - bar_h,
                    right: stripe_w + filled_w.max(0),
                    bottom: h,
                };
                FillRect(mem_dc, &prog_rect, accent_brush);
            }
            DeleteObject(accent_brush as _);

            BitBlt(hdc, 0, 0, w, h, mem_dc, 0, 0, SRCCOPY);
            SelectObject(mem_dc, old_bmp);
            DeleteObject(bmp as _);
            DeleteDC(mem_dc);
        }
    }
}

unsafe extern "system" fn popup_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = unsafe { &*(lparam as *const CREATESTRUCTW) };
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        }
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut PopupInner;
    if !ptr.is_null() {
        let inner = unsafe { &mut *ptr };
        match msg {
            WM_MOUSEACTIVATE => {
                // Never steal focus from the user's active app.
                return MA_NOACTIVATE as LRESULT;
            }
            WM_ERASEBKGND => return 1,
            WM_PAINT => {
                let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
                let hdc = unsafe { BeginPaint(hwnd, &mut ps) };
                if !hdc.is_null() {
                    inner.paint(hdc);
                }
                unsafe {
                    EndPaint(hwnd, &ps);
                }
                return 0;
            }
            WM_MOUSEMOVE => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                let next_close = pt_in_rect(&inner.close_rect, x, y);
                let changed = !inner.hovered || inner.close_hovered != next_close;
                inner.hovered = true;
                inner.close_hovered = next_close;
                if !inner.tracking_leave {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    unsafe {
                        TrackMouseEvent(&mut tme);
                    }
                    inner.tracking_leave = true;
                }
                if changed {
                    unsafe {
                        InvalidateRect(hwnd, ptr::null(), 0);
                    }
                }
                return 0;
            }
            WM_MOUSELEAVE => {
                inner.hovered = false;
                inner.close_hovered = false;
                inner.tracking_leave = false;
                unsafe {
                    InvalidateRect(hwnd, ptr::null(), 0);
                }
                return 0;
            }
            WM_MBUTTONUP => {
                inner.hide_now();
                (inner.callbacks.on_dismissed)();
                return 0;
            }
            WM_LBUTTONUP => {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                if pt_in_rect(&inner.close_rect, x, y) {
                    inner.hide_now();
                    (inner.callbacks.on_dismissed)();
                } else {
                    inner.hide_now();
                    (inner.callbacks.on_click_open)();
                }
                return 0;
            }
            WM_TIMER => {
                if wparam == TIMER_TICK_ID {
                    if matches!(inner.on_tick(), PopupAction::Dismissed) {
                        (inner.callbacks.on_dismissed)();
                    }
                    return 0;
                }
            }
            WM_NCDESTROY => {
                unsafe {
                    KillTimer(hwnd, TIMER_TICK_ID);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    drop(Box::from_raw(ptr));
                }
                return 0;
            }
            _ => {}
        }
    }

    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

impl AlertPopup {
    /// Creates a hidden popup window on the calling Win32 message-loop thread.
    pub fn create(app_icon: HICON, config: PopupConfig, callbacks: PopupCallbacks) -> Option<Self> {
        let class_name = to_wide_nul(POPUP_CLASS_NAME);
        // SAFETY: registers the popup window class once; duplicate error is benign.
        let hinst = unsafe { GetModuleHandleW(ptr::null()) };
        let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
        wc.lpfnWndProc = Some(popup_wnd_proc);
        wc.hInstance = hinst;
        wc.lpszClassName = class_name.as_ptr();
        unsafe {
            RegisterClassW(&wc);
        }

        let inner = Box::new(PopupInner {
            hwnd: ptr::null_mut(),
            app_icon,
            config,
            banner: None,
            extra_queued: 0,
            phase: FadePhase::Hidden,
            alpha: 0,
            hovered: false,
            close_hovered: false,
            tracking_leave: false,
            elapsed_ms: 0,
            width: LOGICAL_W,
            height: LOGICAL_H_MIN,
            dpi_scale: 1.0,
            close_rect: RECT {
                left: 0,
                top: 0,
                right: 0,
                bottom: 0,
            },
            callbacks,
        });
        let raw = Box::into_raw(inner);
        let title = to_wide_nul("Garud Alert");
        // SAFETY: borderless topmost non-activating layered tool window (off taskbar & Alt+Tab).
        let hwnd = unsafe {
            CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP,
                0,
                0,
                LOGICAL_W,
                LOGICAL_H_MIN,
                ptr::null_mut(),
                ptr::null_mut(),
                hinst,
                raw.cast::<c_void>(),
            )
        };
        if hwnd.is_null() {
            unsafe {
                drop(Box::from_raw(raw));
            }
            return None;
        }
        unsafe {
            (*raw).hwnd = hwnd;
        }
        Some(Self { hwnd })
    }

    pub fn update_config(&self, config: PopupConfig) {
        if self.hwnd.is_null() {
            return;
        }
        let ptr = unsafe { GetWindowLongPtrW(self.hwnd, GWLP_USERDATA) } as *mut PopupInner;
        if ptr.is_null() {
            return;
        }
        let inner = unsafe { &mut *ptr };
        let corner_changed = inner.config.corner != config.corner;
        inner.config = config;
        if inner.phase != FadePhase::Hidden {
            if corner_changed {
                inner.position_and_show();
            } else {
                unsafe {
                    InvalidateRect(self.hwnd, ptr::null(), 0);
                }
            }
        }
    }

    pub fn show(&self, banner: TrayBanner, extra_queued: usize, config: PopupConfig) {
        if self.hwnd.is_null() {
            return;
        }
        let ptr = unsafe { GetWindowLongPtrW(self.hwnd, GWLP_USERDATA) } as *mut PopupInner;
        if ptr.is_null() {
            return;
        }
        let inner = unsafe { &mut *ptr };
        inner.config = config;
        inner.show_banner(banner, extra_queued);
    }

    pub fn destroy(&mut self) {
        if !self.hwnd.is_null() {
            unsafe {
                DestroyWindow(self.hwnd);
            }
            self.hwnd = ptr::null_mut();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn popup_origin_anchors_inside_work_area_for_all_corners() {
        let work = (0, 0, 1920, 1032); // 1080p minus 48 px taskbar
        assert_eq!(
            compute_popup_origin(work, 352, 88, 14, PopupCorner::BottomRight),
            (1554, 930)
        );
        assert_eq!(
            compute_popup_origin(work, 352, 88, 14, PopupCorner::BottomLeft),
            (14, 930)
        );
        assert_eq!(
            compute_popup_origin(work, 352, 88, 14, PopupCorner::TopRight),
            (1554, 14)
        );
        assert_eq!(
            compute_popup_origin(work, 352, 88, 14, PopupCorner::TopLeft),
            (14, 14)
        );
    }

    #[test]
    fn popup_origin_clamps_on_tiny_work_area() {
        let work = (10, 20, 200, 100);
        assert_eq!(
            compute_popup_origin(work, 352, 88, 14, PopupCorner::BottomRight),
            (10, 20)
        );
    }
}
