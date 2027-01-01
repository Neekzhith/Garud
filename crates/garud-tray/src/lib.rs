//! Minimal Win32 system tray, close-to-tray, and `Win+Ctrl+G` global hotkey
//! helper for `garud-ui`.
//!
//! Isolated in its own local crate so `garud-ui`, `core-ipc`, and `garud-cli`
//! retain `#![forbid(unsafe_code)]`.
//!
//! Runs a hidden top-level helper window (NOT `HWND_MESSAGE`, so Explorer
//! `TaskbarCreated` broadcasts are still received) on a dedicated thread with
//! a standard Win32 message loop. Cleans up the tray icon and global hotkey on
//! `Drop`.

#![cfg(target_os = "windows")]

mod popup;

pub use popup::{PopupConfig, PopupCorner, PopupTheme};

use std::cell::RefCell;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};

use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{
    CreateBitmap, CreateCompatibleDC, CreateDIBSection, CreateFontW, DeleteDC, DeleteObject,
    DrawTextW, SelectObject, SetBkColor, SetBkMode, SetTextColor, ANTIALIASED_QUALITY, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, DT_CENTER, DT_NOPREFIX, DT_SINGLELINE,
    DT_VCENTER, HBITMAP, HGDIOBJ, OPAQUE,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::Security::{
    CreateWellKnownSid, EqualSid, GetTokenInformation, TokenElevation, TokenGroups,
    WinBuiltinAdministratorsSid, TOKEN_ELEVATION, TOKEN_GROUPS, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{CreateMutexW, GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_WIN,
};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NOTIFYICONDATAW, SEE_MASK_INVOKEIDLIST, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreateIconIndirect, CreatePopupMenu, CreateWindowExW,
    DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW,
    GetCursorPos, GetMessageW, GetSystemMetrics, GetWindowLongPtrW, IsIconic, IsWindow,
    IsWindowVisible, LoadIconW, LoadImageW, PostMessageW, PostQuitMessage, RegisterClassW,
    RegisterWindowMessageW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow, TrackPopupMenu,
    TranslateMessage, CREATESTRUCTW, GWLP_USERDATA, HICON, ICONINFO, IMAGE_ICON, LR_SHARED,
    MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, MSGFLT_ALLOW, SM_CXSMICON,
    SM_CYSMICON, SW_HIDE, SW_RESTORE, SW_SHOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_NONOTIFY,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_DESTROY, WM_DPICHANGED, WM_HOTKEY,
    WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NCCREATE, WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_POPUP,
};

const SINGLE_INSTANCE_MUTEX: &str = "Local\\GarudUI_SingleInstance_v1";
const SHOW_EXISTING_MSG: &str = "GarudShowExistingWindow";

/// Process-lifetime mutex guard enforcing one `garud-ui` instance per user session.
pub struct SingleInstanceGuard {
    handle: usize,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if self.handle != 0 {
            // SAFETY: handle was returned by `CreateMutexW` and is closed once.
            unsafe {
                CloseHandle(self.handle as _);
            }
            self.handle = 0;
        }
    }
}

/// Acquires the local single-instance mutex for `garud-ui`.
///
/// When another instance already holds it, signals the existing window to
/// restore and focus itself, then returns `None` so this duplicate exits cleanly
/// without spawning duplicate tray icons or triggering hotkey error 1409.
pub fn acquire_single_instance() -> Option<SingleInstanceGuard> {
    acquire_single_instance_with_wait(false)
}

/// Like [`acquire_single_instance`], but when `wait_for_handoff` is `true`
/// (used when relaunching elevated via [`relaunch_as_admin`]), waits briefly
/// for the exiting previous instance to release the session mutex.
pub fn acquire_single_instance_with_wait(wait_for_handoff: bool) -> Option<SingleInstanceGuard> {
    let attempts = if wait_for_handoff { 30 } else { 1 };
    let name = to_wide_nul(SINGLE_INSTANCE_MUTEX);
    for attempt in 0..attempts {
        // SAFETY: `name` is NUL-terminated UTF-16; null security attributes select default user-session DACL.
        let handle = unsafe { CreateMutexW(ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            // Fail open if OS refuses mutex creation so the user isn't locked out.
            return Some(SingleInstanceGuard { handle: 0 });
        }
        let err = unsafe { GetLastError() };
        if err != ERROR_ALREADY_EXISTS {
            return Some(SingleInstanceGuard {
                handle: handle as usize,
            });
        }
        unsafe { CloseHandle(handle) };
        if wait_for_handoff && attempt + 1 < attempts {
            thread::sleep(std::time::Duration::from_millis(100));
            continue;
        }
        unsafe {
            let show_name = to_wide_nul(SHOW_EXISTING_MSG);
            let msg = RegisterWindowMessageW(show_name.as_ptr());
            let tray_class = to_wide_nul("GarudTrayHelperWindow");
            let tray_hwnd = FindWindowW(tray_class.as_ptr(), ptr::null());
            if !tray_hwnd.is_null() && msg != 0 {
                PostMessageW(tray_hwnd, msg, 0, 0);
            } else {
                let title = to_wide_nul("Garud");
                let main_hwnd = FindWindowW(ptr::null(), title.as_ptr());
                if !main_hwnd.is_null() {
                    show_and_focus(main_hwnd);
                }
            }
        }
        return None;
    }
    None
}

/// Launches a new elevated copy of the current executable (`runas` UAC prompt)
/// passing `--elevated-handoff` so it waits for this instance to exit.
/// Returns `true` if Windows accepted the elevation launch.
pub fn relaunch_as_admin() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let verb = to_wide_nul("runas");
    let file = to_wide_nul(&exe.to_string_lossy());
    let params = to_wide_nul("--elevated-handoff");
    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = SW_SHOW;
    // SAFETY: all wide strings remain alive for the synchronous ShellExecuteExW call.
    unsafe { ShellExecuteExW(&mut sei) != 0 }
}

/// Returns `true` when the current `garud-ui` process holds an elevated
/// `BUILTIN\Administrators` token (or `LocalSystem`). Fails closed (`false`).
pub fn is_current_process_elevated() -> bool {
    let mut token: windows_sys::Win32::Foundation::HANDLE = ptr::null_mut();
    // SAFETY: pseudo-handle from GetCurrentProcess; `token` is closed before return.
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len: u32 = 0;
    let elev_ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    if elev_ok == 0 || elevation.TokenIsElevated == 0 {
        unsafe { CloseHandle(token) };
        return false;
    }
    let mut admin_sid = [0u8; 68];
    let mut admin_len = admin_sid.len() as u32;
    let created = unsafe {
        CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            ptr::null_mut(),
            admin_sid.as_mut_ptr().cast(),
            &mut admin_len,
        )
    };
    if created == 0 {
        unsafe { CloseHandle(token) };
        return false;
    }
    let mut groups_len: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenGroups, ptr::null_mut(), 0, &mut groups_len);
    }
    if groups_len == 0 {
        unsafe { CloseHandle(token) };
        return false;
    }
    let mut groups_buf = vec![0u8; groups_len as usize];
    let got_groups = unsafe {
        GetTokenInformation(
            token,
            TokenGroups,
            groups_buf.as_mut_ptr().cast(),
            groups_buf.len() as u32,
            &mut groups_len,
        )
    };
    let mut is_admin = false;
    if got_groups != 0 {
        const SE_GROUP_ENABLED: u32 = 0x0000_0004;
        unsafe {
            let tg = groups_buf.as_ptr().cast::<TOKEN_GROUPS>();
            let count = (*tg).GroupCount as usize;
            let first = (*tg).Groups.as_ptr();
            for i in 0..count {
                let entry = &*first.add(i);
                if (entry.Attributes & SE_GROUP_ENABLED) != 0
                    && EqualSid(entry.Sid, admin_sid.as_mut_ptr().cast()) != 0
                {
                    is_admin = true;
                    break;
                }
            }
        }
    }
    unsafe { CloseHandle(token) };
    is_admin
}

const TRAY_ICON_ID: u32 = 1;
const HOTKEY_SUMMON_ID: i32 = 0x4741; // "GA" (Win+Ctrl+G)
const HOTKEY_TOGGLE_ID: i32 = 0x4742; // Win+Ctrl+A (show/hide)
const HOTKEY_PIN_ID: i32 = 0x4743;    // Win+Alt+P (quick pin)
const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_UPDATE_TIP: u32 = WM_APP + 2;
const WM_APP_SHOW_BANNER: u32 = WM_APP + 3;
const WM_APP_POPUP_CLICK: u32 = WM_APP + 4;
const WM_APP_POPUP_DISMISSED: u32 = WM_APP + 5;

const BANNER_QUEUE_CAP: usize = 6;
const BANNER_MIN_INTERVAL_MS: u64 = 2_500;

thread_local! {
    static ALERT_POPUP: RefCell<Option<popup::AlertPopup>> = const { RefCell::new(None) };
}

/// Severity accent shown on custom floating desktop alert popups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BannerSeverity {
    #[default]
    Info,
    Warning,
    Error,
}

impl BannerSeverity {
    fn rank(self) -> u8 {
        match self {
            BannerSeverity::Info => 0,
            BannerSeverity::Warning => 1,
            BannerSeverity::Error => 2,
        }
    }
}

/// One transient desktop balloon notification queued on the user-session tray icon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayBanner {
    pub title: String,
    pub body: String,
    pub severity: BannerSeverity,
}

/// Bounded coalescing queue so alert bursts fold cleanly into one follow-up
/// summary banner (Windows displays only one tray balloon at a time).
#[derive(Debug, Default)]
struct BannerQueue {
    items: VecDeque<TrayBanner>,
    active: bool,
    last_shown_ms: u64,
}

impl BannerQueue {
    fn push(&mut self, banner: TrayBanner) {
        if self.items.len() >= BANNER_QUEUE_CAP {
            self.items.pop_front();
        }
        self.items.push_back(banner);
    }

    fn take_next_if_ready(&mut self, now_ms: u64, force_after_dismiss: bool) -> Option<TrayBanner> {
        if self.items.is_empty() {
            return None;
        }
        if !force_after_dismiss && self.active && now_ms.saturating_sub(self.last_shown_ms) < BANNER_MIN_INTERVAL_MS {
            return None;
        }
        let next = if self.items.len() == 1 {
            self.items.pop_front()?
        } else {
            let count = self.items.len();
            let mut max_sev = BannerSeverity::Info;
            let mut latest_body = String::new();
            while let Some(item) = self.items.pop_front() {
                if item.severity.rank() > max_sev.rank() {
                    max_sev = item.severity;
                }
                latest_body = item.body;
            }
            TrayBanner {
                title: format!("Garud · {count} new alerts"),
                body: latest_body,
                severity: max_sev,
            }
        };
        self.active = true;
        self.last_shown_ms = now_ms;
        Some(next)
    }

    fn mark_dismissed(&mut self) {
        self.active = false;
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

const CMD_OPEN: usize = 1001;
const CMD_TOGGLE_ENFORCEMENT: usize = 1002;
const CMD_TOGGLE_PAUSE_MONITORING: usize = 1005;
const CMD_TOGGLE_MINI_GAUGE: usize = 1004;
const CMD_QUIT: usize = 1003;

const EMBEDDED_ICON_ID: usize = 1;
pub const MINI_GAUGE_SIZE: usize = 16;
pub const TRAY_METRIC_COUNT: usize = 11;

/// Selectable system tray icon mode (`Eagle` is the default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrayMetric {
    #[default]
    Eagle = 0,
    Cpu = 1,
    CpuTemp = 2,
    Gpu0 = 3,
    GpuTemp0 = 4,
    Gpu1 = 5,
    GpuTemp1 = 6,
    Ram = 7,
    Disk = 8,
    NetIn = 9,
    NetOut = 10,
}

impl TrayMetric {
    /// All 10 live numeric metrics shown in the Customize -> Tray preview strip.
    pub const ALL_METRICS: [TrayMetric; 10] = [
        TrayMetric::Cpu,
        TrayMetric::CpuTemp,
        TrayMetric::Gpu0,
        TrayMetric::GpuTemp0,
        TrayMetric::Gpu1,
        TrayMetric::GpuTemp1,
        TrayMetric::Ram,
        TrayMetric::Disk,
        TrayMetric::NetIn,
        TrayMetric::NetOut,
    ];

    /// All 11 tray icons including the default Eagle menu/restore icon.
    pub const ALL_WITH_EAGLE: [TrayMetric; TRAY_METRIC_COUNT] = [
        TrayMetric::Eagle,
        TrayMetric::Cpu,
        TrayMetric::CpuTemp,
        TrayMetric::Gpu0,
        TrayMetric::GpuTemp0,
        TrayMetric::Gpu1,
        TrayMetric::GpuTemp1,
        TrayMetric::Ram,
        TrayMetric::Disk,
        TrayMetric::NetIn,
        TrayMetric::NetOut,
    ];

    /// Stable Win32 `NOTIFYICONDATAW::uID` for this metric icon.
    pub const fn tray_icon_id(self) -> u32 {
        TRAY_ICON_ID + self as u32
    }

    pub fn from_icon_id(id: u32) -> Option<Self> {
        let idx = id.checked_sub(TRAY_ICON_ID)? as usize;
        Self::ALL_WITH_EAGLE.get(idx).copied()
    }

    pub const fn id_str(self) -> &'static str {
        match self {
            TrayMetric::Eagle => "eagle",
            TrayMetric::Cpu => "cpu",
            TrayMetric::CpuTemp => "cpu_temp",
            TrayMetric::Gpu0 => "gpu0",
            TrayMetric::GpuTemp0 => "gpu_temp0",
            TrayMetric::Gpu1 => "gpu1",
            TrayMetric::GpuTemp1 => "gpu_temp1",
            TrayMetric::Ram => "ram",
            TrayMetric::Disk => "disk",
            TrayMetric::NetIn => "net_in",
            TrayMetric::NetOut => "net_out",
        }
    }

    pub fn from_id(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "cpu" => TrayMetric::Cpu,
            "cpu_temp" => TrayMetric::CpuTemp,
            "gpu0" => TrayMetric::Gpu0,
            "gpu_temp0" => TrayMetric::GpuTemp0,
            "gpu1" => TrayMetric::Gpu1,
            "gpu_temp1" => TrayMetric::GpuTemp1,
            "ram" => TrayMetric::Ram,
            "disk" => TrayMetric::Disk,
            "net_in" => TrayMetric::NetIn,
            "net_out" => TrayMetric::NetOut,
            _ => TrayMetric::Eagle,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            TrayMetric::Eagle => "Eagle Logo",
            TrayMetric::Cpu => "CPU %",
            TrayMetric::CpuTemp => "CPU Temp",
            TrayMetric::Gpu0 => "GPU 0 %",
            TrayMetric::GpuTemp0 => "GPU 0 Temp",
            TrayMetric::Gpu1 => "GPU 1 %",
            TrayMetric::GpuTemp1 => "GPU 1 Temp",
            TrayMetric::Ram => "RAM %",
            TrayMetric::Disk => "Disk",
            TrayMetric::NetIn => "Net In",
            TrayMetric::NetOut => "Net Out",
        }
    }
}

/// Rendered spec key used to skip redundant `HICON` rebuilds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum TrayIconKey {
    Eagle,
    MiniGauge(u8, u8),
    Metric {
        metric: TrayMetric,
        text: String,
        bar_bucket: u8,
        rgb: (u8, u8, u8),
    },
}

/// Visual style for per-metric 16×16 tray icons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrayIconStyle {
    #[default]
    HeatBar,
    Mono,
    Accent,
}

impl TrayIconStyle {
    pub const fn id_str(self) -> &'static str {
        match self {
            TrayIconStyle::HeatBar => "heat",
            TrayIconStyle::Mono => "mono",
            TrayIconStyle::Accent => "accent",
        }
    }

    pub fn from_id(id: &str) -> Self {
        match id.trim().to_ascii_lowercase().as_str() {
            "mono" => TrayIconStyle::Mono,
            "accent" => TrayIconStyle::Accent,
            _ => TrayIconStyle::HeatBar,
        }
    }
}

/// Events raised by the tray icon, context menu, or global hotkeys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    ShowWindow,
    OpenMetricTab(TrayMetric),
    ToggleEnforcement,
    TogglePauseMonitoring,
    ToggleMiniGauge,
    QuickPin,
    Quit,
}

/// Snapshot of UI/daemon state reflected in the tray tooltips, icons, and context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrayState {
    pub online: bool,
    pub enforcement_enabled: bool,
    pub passive_bypass: bool,
    pub monitoring_paused: bool,
    pub cpu_pct: Option<u8>,
    pub cpu_temp_c: Option<u8>,
    pub gpu0_pct: Option<u8>,
    pub gpu0_temp_c: Option<u8>,
    pub gpu1_pct: Option<u8>,
    pub gpu1_temp_c: Option<u8>,
    pub ram_pct: Option<u8>,
    pub disk_bps: u64,
    pub net_down_bps: u64,
    pub net_up_bps: u64,
    pub mini_gauge: bool,
    pub tray_metric: TrayMetric,
    /// Enabled independent tray icons indexed by `TrayMetric as usize`.
    /// Defaults to `[true, false, ...]` (Eagle logo only).
    pub active_metrics: [bool; TRAY_METRIC_COUNT],
    pub icon_style: TrayIconStyle,
    /// Optional fixed RGB override for per-metric icons (overrides heat color).
    pub icon_rgb_override: Option<(u8, u8, u8)>,
    /// Visual style & placement for Garud's custom floating alert popup.
    pub popup_config: PopupConfig,
}

impl Default for TrayState {
    fn default() -> Self {
        let mut active_metrics = [false; TRAY_METRIC_COUNT];
        active_metrics[TrayMetric::Eagle as usize] = true;
        Self {
            online: false,
            enforcement_enabled: true,
            passive_bypass: false,
            monitoring_paused: false,
            cpu_pct: None,
            cpu_temp_c: None,
            gpu0_pct: None,
            gpu0_temp_c: None,
            gpu1_pct: None,
            gpu1_temp_c: None,
            ram_pct: None,
            disk_bps: 0,
            net_down_bps: 0,
            net_up_bps: 0,
            mini_gauge: false,
            tray_metric: TrayMetric::Eagle,
            active_metrics,
            icon_style: TrayIconStyle::HeatBar,
            icon_rgb_override: None,
            popup_config: PopupConfig::default(),
        }
    }
}

/// Quantizes a 0..=100 percentage to 5% buckets so HICON rebuilds stay rare.
pub fn quantize_pct(pct: u8) -> u8 {
    ((pct.min(100) + 2) / 5 * 5).min(100)
}

fn compact_net(bps: u64) -> String {
    if bps >= 1_000_000 {
        format!("{:.1}M", bps as f64 / 1_000_000.0)
    } else if bps >= 1_000 {
        format!("{:.0}K", bps as f64 / 1_000.0)
    } else {
        format!("{bps}B")
    }
}

impl TrayState {
    /// Returns the concise dynamic tooltip shown on tray icon hover.
    pub fn tooltip(&self) -> String {
        if !self.online {
            return "Garud — Offline".to_string();
        }
        let fw = if self.monitoring_paused {
            "Monitoring Paused"
        } else if self.passive_bypass {
            "FW Bypass"
        } else if self.enforcement_enabled {
            "FW ON"
        } else {
            "FW OFF"
        };
        if let (Some(cpu), Some(ram)) = (self.cpu_pct, self.ram_pct) {
            format!(
                "Garud — {fw}\nCPU {cpu}% · RAM {ram}% · ↓{} ↑{}",
                compact_net(self.net_down_bps),
                compact_net(self.net_up_bps)
            )
        } else if self.passive_bypass {
            "Garud — Passive Bypass (Firewall OFF)".to_string()
        } else if self.enforcement_enabled {
            "Garud — Firewall ON".to_string()
        } else {
            "Garud — Firewall OFF".to_string()
        }
    }

    /// Returns the concise dynamic tooltip for one specific independent tray icon.
    pub fn tooltip_for(&self, metric: TrayMetric) -> String {
        if metric == TrayMetric::Eagle {
            return self.tooltip();
        }
        if !self.online {
            return format!("Garud {} — Offline", metric.label());
        }
        let reading = match metric {
            TrayMetric::Eagle => String::new(),
            TrayMetric::Cpu => self.cpu_pct.map_or("—".into(), |v| format!("{v}%")),
            TrayMetric::CpuTemp => self.cpu_temp_c.map_or("—".into(), |v| format!("{v}°C")),
            TrayMetric::Gpu0 => self.gpu0_pct.map_or("—".into(), |v| format!("{v}%")),
            TrayMetric::GpuTemp0 => self.gpu0_temp_c.map_or("—".into(), |v| format!("{v}°C")),
            TrayMetric::Gpu1 => self.gpu1_pct.map_or("—".into(), |v| format!("{v}%")),
            TrayMetric::GpuTemp1 => self.gpu1_temp_c.map_or("—".into(), |v| format!("{v}°C")),
            TrayMetric::Ram => self.ram_pct.map_or("—".into(), |v| format!("{v}%")),
            TrayMetric::Disk => format!("{}/s", compact_net(self.disk_bps)),
            TrayMetric::NetIn => format!("↓ {}/s", compact_net(self.net_down_bps)),
            TrayMetric::NetOut => format!("↑ {}/s", compact_net(self.net_up_bps)),
        };
        format!("Garud {}: {reading}\nClick to open tab · Right-click for menu", metric.label())
    }

    /// Returns the desired icon key for one independent tray icon slot.
    fn icon_key_for(&self, metric: TrayMetric) -> TrayIconKey {
        if !self.online {
            return TrayIconKey::Eagle;
        }
        if metric == TrayMetric::Eagle {
            if self.mini_gauge {
                return TrayIconKey::MiniGauge(
                    quantize_pct(self.cpu_pct.unwrap_or(0)),
                    quantize_pct(self.ram_pct.unwrap_or(0)),
                );
            }
            return TrayIconKey::Eagle;
        }
        let spec = styled_metric_spec(self, metric);
        let bar_bucket = ((spec.bar_frac.clamp(0.0, 1.0) * 14.0).round() as u8).min(14);
        TrayIconKey::Metric {
            metric,
            text: spec.text,
            bar_bucket,
            rgb: spec.rgb,
        }
    }

    /// Returns the list of enabled independent tray metrics (always at least `Eagle`).
    pub fn enabled_metrics(&self) -> Vec<TrayMetric> {
        let mut out: Vec<TrayMetric> = TrayMetric::ALL_WITH_EAGLE
            .iter()
            .copied()
            .filter(|m| self.active_metrics[*m as usize])
            .collect();
        if out.is_empty() {
            out.push(TrayMetric::Eagle);
        }
        out
    }

    /// True when the context menu's Firewall Enforcement checkbox should be checked.
    pub fn enforcement_checked(&self) -> bool {
        self.online && !self.passive_bypass && self.enforcement_enabled
    }

    /// True when the context menu's Firewall Enforcement item should be clickable.
    pub fn enforcement_enabled_in_menu(&self) -> bool {
        self.online && !self.passive_bypass
    }
}

/// Visual descriptor for one 16×16 per-metric tray icon.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricIconSpec {
    pub text: String,
    pub bar_frac: f32,
    pub rgb: (u8, u8, u8),
    /// `None` = standard bottom bar, `Some(true)` = down arrow (Net In), `Some(false)` = up arrow (Net Out).
    pub net_arrow_down: Option<bool>,
}

fn heat_rgb(pct: f32, base: (u8, u8, u8), warn: f32, hot: f32) -> (u8, u8, u8) {
    if pct >= hot {
        (0xFF, 0x45, 0x3A) // coral red
    } else if pct >= warn {
        (0xFB, 0xBF, 0x24) // amber
    } else {
        base
    }
}

fn compact_icon_rate(bps: u64) -> (String, f32) {
    let mb_s = bps as f64 / 1_000_000.0;
    if mb_s >= 100.0 {
        ("99M".to_string(), 1.0)
    } else if mb_s >= 10.0 {
        (format!("{mb_s:.0}M"), (mb_s / 100.0).clamp(0.0, 1.0) as f32)
    } else if mb_s >= 1.0 {
        (format!("{mb_s:.0}M"), (mb_s / 100.0).clamp(0.0, 1.0) as f32)
    } else if mb_s >= 0.1 {
        (format!("{mb_s:.1}"), (mb_s / 100.0).clamp(0.0, 1.0) as f32)
    } else if bps >= 1_000 {
        let kb = (bps / 1_000).min(99);
        (format!("{kb}K"), (kb as f32 / 1000.0).clamp(0.05, 1.0))
    } else if bps > 0 {
        ("1K".to_string(), 0.05)
    } else {
        ("0".to_string(), 0.0)
    }
}

/// Applies `TrayState::icon_style` and optional `icon_rgb_override` to a metric spec.
pub fn styled_metric_spec(state: &TrayState, metric: TrayMetric) -> MetricIconSpec {
    let mut spec = metric_icon_spec(state, metric);
    spec.rgb = match (state.icon_style, state.icon_rgb_override) {
        (TrayIconStyle::Mono, _) => (0xE6, 0xEA, 0xF2),
        (_, Some(custom)) => custom,
        _ => spec.rgb,
    };
    spec
}

/// Computes the crisp label, bar fraction, and accent RGB for a `TrayMetric`.
pub fn metric_icon_spec(state: &TrayState, metric: TrayMetric) -> MetricIconSpec {
    match metric {
        TrayMetric::Eagle | TrayMetric::Cpu => {
            let v = state.cpu_pct.unwrap_or(0);
            MetricIconSpec {
                text: format!("{v}"),
                bar_frac: f32::from(v) / 100.0,
                rgb: heat_rgb(f32::from(v), (0x4C, 0xC9, 0xF0), 60.0, 85.0),
                net_arrow_down: None,
            }
        }
        TrayMetric::CpuTemp => match state.cpu_temp_c {
            Some(t) => MetricIconSpec {
                text: format!("{t}"),
                bar_frac: (f32::from(t) / 100.0).clamp(0.0, 1.0),
                rgb: heat_rgb(f32::from(t), (0x4C, 0xC9, 0xF0), 65.0, 85.0),
                net_arrow_down: None,
            },
            None => MetricIconSpec {
                text: "--".to_string(),
                bar_frac: 0.0,
                rgb: (0x64, 0x74, 0x8B),
                net_arrow_down: None,
            },
        },
        TrayMetric::Gpu0 => match state.gpu0_pct {
            Some(v) => MetricIconSpec {
                text: format!("{v}"),
                bar_frac: f32::from(v) / 100.0,
                rgb: heat_rgb(f32::from(v), (0x2D, 0xD4, 0xBF), 60.0, 85.0),
                net_arrow_down: None,
            },
            None => MetricIconSpec {
                text: "--".to_string(),
                bar_frac: 0.0,
                rgb: (0x64, 0x74, 0x8B),
                net_arrow_down: None,
            },
        },
        TrayMetric::GpuTemp0 => match state.gpu0_temp_c {
            Some(t) => MetricIconSpec {
                text: format!("{t}"),
                bar_frac: (f32::from(t) / 100.0).clamp(0.0, 1.0),
                rgb: heat_rgb(f32::from(t), (0x2D, 0xD4, 0xBF), 65.0, 85.0),
                net_arrow_down: None,
            },
            None => MetricIconSpec {
                text: "--".to_string(),
                bar_frac: 0.0,
                rgb: (0x64, 0x74, 0x8B),
                net_arrow_down: None,
            },
        },
        TrayMetric::Gpu1 => match state.gpu1_pct {
            Some(v) => MetricIconSpec {
                text: format!("{v}"),
                bar_frac: f32::from(v) / 100.0,
                rgb: heat_rgb(f32::from(v), (0x58, 0x82, 0xFA), 60.0, 85.0),
                net_arrow_down: None,
            },
            None => MetricIconSpec {
                text: "--".to_string(),
                bar_frac: 0.0,
                rgb: (0x64, 0x74, 0x8B),
                net_arrow_down: None,
            },
        },
        TrayMetric::GpuTemp1 => match state.gpu1_temp_c {
            Some(t) => MetricIconSpec {
                text: format!("{t}"),
                bar_frac: (f32::from(t) / 100.0).clamp(0.0, 1.0),
                rgb: heat_rgb(f32::from(t), (0x58, 0x82, 0xFA), 65.0, 85.0),
                net_arrow_down: None,
            },
            None => MetricIconSpec {
                text: "--".to_string(),
                bar_frac: 0.0,
                rgb: (0x64, 0x74, 0x8B),
                net_arrow_down: None,
            },
        },
        TrayMetric::Ram => {
            let v = state.ram_pct.unwrap_or(0);
            MetricIconSpec {
                text: format!("{v}"),
                bar_frac: f32::from(v) / 100.0,
                rgb: heat_rgb(f32::from(v), (0x9B, 0x87, 0xF5), 70.0, 88.0),
                net_arrow_down: None,
            }
        }
        TrayMetric::Disk => {
            let (txt, frac) = compact_icon_rate(state.disk_bps);
            let mb_s = state.disk_bps as f32 / 1_000_000.0;
            MetricIconSpec {
                text: txt,
                bar_frac: frac,
                rgb: heat_rgb(mb_s, (0x60, 0xA5, 0xFA), 50.0, 250.0),
                net_arrow_down: None,
            }
        }
        TrayMetric::NetIn => {
            let (txt, frac) = compact_icon_rate(state.net_down_bps);
            MetricIconSpec {
                text: txt,
                bar_frac: frac,
                rgb: (0x34, 0xD3, 0x99),
                net_arrow_down: Some(true),
            }
        }
        TrayMetric::NetOut => {
            let (txt, frac) = compact_icon_rate(state.net_up_bps);
            MetricIconSpec {
                text: txt,
                bar_frac: frac,
                rgb: (0x60, 0xA5, 0xFA),
                net_arrow_down: Some(false),
            }
        }
    }
}


/// Returns the OS-reported DPI-scaled small tray icon dimension in pixels,
/// clamped to `16..=48` (e.g., 16 @ 100%, 20 @ 125%, 24 @ 150%, 32 @ 200%).
pub fn os_tray_icon_size() -> usize {
    // SAFETY: `GetDpiForSystem` and `GetSystemMetricsForDpi` have no preconditions.
    let dpi = unsafe { GetDpiForSystem() };
    os_tray_icon_size_for_dpi(dpi)
}

fn os_tray_icon_size_for_hwnd(hwnd: HWND) -> usize {
    let dpi = if !hwnd.is_null() {
        // SAFETY: queries monitor DPI for a live window handle.
        let d = unsafe { GetDpiForWindow(hwnd) };
        if d > 0 { d } else { unsafe { GetDpiForSystem() } }
    } else {
        unsafe { GetDpiForSystem() }
    };
    os_tray_icon_size_for_dpi(dpi)
}

fn os_tray_icon_size_for_dpi(dpi: u32) -> usize {
    let s = if dpi > 0 {
        unsafe {
            GetSystemMetricsForDpi(SM_CXSMICON, dpi)
                .max(GetSystemMetricsForDpi(SM_CYSMICON, dpi))
        }
    } else {
        unsafe { GetSystemMetrics(SM_CXSMICON).max(GetSystemMetrics(SM_CYSMICON)) }
    };
    if s <= 0 {
        MINI_GAUGE_SIZE
    } else {
        (s as usize).clamp(16, 48)
    }
}

/// Signed distance from point `(px, py)` to a centered rounded rectangle.
#[inline]
fn sd_round_box(px: f32, py: f32, half_w: f32, half_h: f32, radius: f32) -> f32 {
    let qx = px.abs() - (half_w - radius);
    let qy = py.abs() - (half_h - radius);
    let outside = qx.max(0.0).hypot(qy.max(0.0));
    let inside = qx.max(qy).min(0.0);
    outside + inside - radius
}

#[inline]
fn blend_over_rgb(dst: &mut [f32; 3], rgb: (u8, u8, u8), cov: f32) {
    let c = cov.clamp(0.0, 1.0);
    let inv = 1.0 - c;
    dst[0] = dst[0] * inv + rgb.0 as f32 * c;
    dst[1] = dst[1] * inv + rgb.1 as f32 * c;
    dst[2] = dst[2] * inv + rgb.2 as f32 * c;
}

/// Rasterizes bold `Segoe UI` text onto a grayscale supersampled mask and
/// returns `(mask, width, height, tight_ink_bbox)`.
fn rasterize_text_mask(text: &str, font_px: i32) -> Option<(Vec<u8>, usize, usize, (usize, usize, usize, usize))> {
    let cw = (font_px.max(24) * text.chars().count().max(1) as i32 + 48).clamp(64, 512) as usize;
    let ch = (font_px.max(24) * 2).clamp(64, 256) as usize;

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: cw as i32,
            biHeight: -(ch as i32), // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..unsafe { std::mem::zeroed() }
        },
        bmiColors: [unsafe { std::mem::zeroed() }; 1],
    };

    let mut bits: *mut c_void = ptr::null_mut();
    // SAFETY: renders white grayscale-AA bold text on black into a temporary top-down DIB.
    unsafe {
        let dc = CreateCompatibleDC(ptr::null_mut());
        if dc.is_null() {
            return None;
        }
        let bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0);
        if bmp.is_null() || bits.is_null() {
            if !bmp.is_null() {
                DeleteObject(bmp as _);
            }
            DeleteDC(dc);
            return None;
        }
        let old_bmp = SelectObject(dc, bmp as HGDIOBJ);
        ptr::write_bytes(bits.cast::<u8>(), 0, cw * ch * 4);

        let face = to_wide_nul("Segoe UI");
        let font = CreateFontW(
            -font_px,
            0,
            0,
            0,
            700, // FW_BOLD — crisp uniform strokes
            0,
            0,
            0,
            1, // DEFAULT_CHARSET
            0,
            0,
            ANTIALIASED_QUALITY as u32, // pure grayscale AA (zero RGB subpixel fringing)
            0,
            face.as_ptr(),
        );
        let old_font = SelectObject(dc, font as HGDIOBJ);
        SetBkMode(dc, OPAQUE as i32);
        SetBkColor(dc, 0x0000_0000);
        SetTextColor(dc, 0x00FF_FFFF);

        let wide = to_wide_nul(text);
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: cw as i32,
            bottom: ch as i32,
        };
        DrawTextW(
            dc,
            wide.as_ptr(),
            -1,
            &mut rc,
            DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
        );

        let raw = std::slice::from_raw_parts(bits.cast::<u8>(), cw * ch * 4);
        let mut mask = vec![0u8; cw * ch];
        let mut min_x = cw;
        let mut min_y = ch;
        let mut max_x = 0usize;
        let mut max_y = 0usize;
        for y in 0..ch {
            for x in 0..cw {
                let i = (y * cw + x) * 4;
                // Maximum channel gives clean grayscale coverage.
                let v = raw[i].max(raw[i + 1]).max(raw[i + 2]);
                mask[y * cw + x] = v;
                if v > 12 {
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);
                }
            }
        }

        SelectObject(dc, old_font);
        DeleteObject(font as _);
        SelectObject(dc, old_bmp);
        DeleteObject(bmp as _);
        DeleteDC(dc);

        if min_x <= max_x && min_y <= max_y {
            Some((mask, cw, ch, (min_x, min_y, max_x + 1, max_y + 1)))
        } else {
            None
        }
    }
}

/// Bilinearly samples a grayscale mask with clamp-to-zero outside bounds.
#[inline]
fn sample_mask(mask: &[u8], mw: usize, mh: usize, x: f32, y: f32) -> f32 {
    if x < 0.0 || y < 0.0 || x >= (mw as f32) || y >= (mh as f32) {
        return 0.0;
    }
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(mw - 1);
    let y1 = (y0 + 1).min(mh - 1);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let v00 = mask[y0 * mw + x0] as f32;
    let v10 = mask[y0 * mw + x1] as f32;
    let v01 = mask[y1 * mw + x0] as f32;
    let v11 = mask[y1 * mw + x1] as f32;
    let top = v00 + (v10 - v00) * fx;
    let bot = v01 + (v11 - v01) * fx;
    (top + (bot - top) * fy) / 255.0
}

/// Signed distance to a symmetrical vertical arrow centered at `cx`.
fn sd_sym_arrow(px: f32, py: f32, cx: f32, top: f32, bot: f32, half_wing: f32, down: bool) -> f32 {
    let h = (bot - top).max(2.0);
    let head_h = (h * 0.56).max(1.5);
    let shaft_half = (half_wing * 0.34).clamp(0.65, 2.2);
    let ax = (px - cx).abs();

    // Flip vertically so math works on a downward-pointing arrow.
    let y = if down { py - top } else { bot - py };
    let shaft_end = h - head_h;

    let d_shaft = if y >= 0.0 && y <= shaft_end + 0.5 {
        (ax - shaft_half).max(-y).max(y - (shaft_end + 0.5))
    } else {
        (ax - shaft_half).max(0.0).hypot((y - 0.0).min(0.0).abs().max((y - shaft_end).max(0.0)))
    };

    // Symmetrical triangle head from `y = shaft_end` (width `2 * half_wing`) to `y = h` (tip).
    let hy = y - shaft_end;
    let t = (hy / head_h).clamp(0.0, 1.0);
    let edge_w = half_wing * (1.0 - t);
    let d_head = if hy >= 0.0 && hy <= head_h {
        (ax - edge_w).max(-hy).max(hy - head_h)
    } else if hy < 0.0 {
        (ax - half_wing).max(0.0).hypot(-hy)
    } else {
        ax.hypot(hy - head_h)
    };
    d_shaft.min(d_head)
}

/// Renders a crisp, symmetrical, DPI-aware bottom-up BGRA numeric metric icon
/// using 4× supersampled bold TrueType text, tight optical ink-bbox centering,
/// an SDF anti-aliased rounded plate with subtle rim (visible on both dark and
/// light taskbars), and premultiplied alpha.
pub fn render_metric_icon_bgra_sized(spec: &MetricIconSpec, size: usize) -> Vec<u8> {
    let n = size.clamp(16, 64);
    let nf = n as f32;
    let (ar, ag, ab) = spec.rgb;

    // 1. Pre-rasterize crisp bold TrueType text once at high resolution.
    let label: String = spec.text.chars().take(4).collect();
    let is_net = spec.net_arrow_down.is_some();
    let font_px = if n >= 48 { 112 } else { 88 };
    let text_data = rasterize_text_mask(&label, font_px);

    // 2. Define symmetrical layout geometry in continuous pixel space.
    let plate_pad = 0.0_f32;
    let plate_hw = nf * 0.5 - plate_pad;
    let plate_hh = nf * 0.5 - plate_pad;
    let plate_r = (nf * 0.19).clamp(2.5, 11.0);

    let bar_h = if n <= 16 {
        2.0
    } else if n <= 24 {
        3.0
    } else if n <= 36 {
        4.0
    } else if n <= 52 {
        5.0
    } else {
        6.0
    };
    let bar_margin_x = (nf * 0.11).round().max(1.0);
    let bar_bot = nf - (nf * 0.06).round().max(1.0);
    let bar_top = bar_bot - bar_h;
    let bar_l = bar_margin_x;
    let bar_r = nf - bar_margin_x;
    let bar_track_w = (bar_r - bar_l).max(1.0);
    let bar_fill_r = bar_l + (bar_track_w * spec.bar_frac.clamp(0.0, 1.0));

    // Target box where the tight ink bounding box will sit optically centered.
    let (target_l, target_r, target_t, target_b) = if is_net {
        let sx = (nf * 0.08).max(1.0);
        let top = (nf * 0.09).max(1.0);
        let bot = (nf * 0.55).max(top + 5.0);
        (sx, nf - sx, top, bot)
    } else {
        let sx = (nf * 0.09).max(1.0);
        let top = (nf * 0.11).max(1.2);
        let bot = (bar_top - (nf * 0.09).max(1.2)).max(top + 5.0);
        (sx, nf - sx, top, bot)
    };
    let target_w = (target_r - target_l).max(1.0);
    let target_h = (target_b - target_t).max(1.0);

    // Uniform scale preserving glyph proportions & uniform stroke weight.
    let text_map = text_data.as_ref().map(|(_m, _mw, _mh, (x0, y0, x1, y1))| {
        let iw = (x1 - x0) as f32;
        let ih = (y1 - y0) as f32;
        let fit_scale = (target_w / iw).min(target_h / ih);
        let draw_w = iw * fit_scale;
        let draw_h = ih * fit_scale;
        let dst_x0 = (nf - draw_w) * 0.5;
        let dst_y0 = target_t + (target_h - draw_h) * 0.5;
        (dst_x0, dst_y0, fit_scale, *x0 as f32, *y0 as f32, *x1 as f32, *y1 as f32)
    });

    // Net arrow geometry centered exactly on `nf * 0.5`.
    let arrow_top = (nf * 0.60).floor();
    let arrow_bot = nf - (nf * 0.08).max(1.0);
    let arrow_hw = (nf * 0.21).clamp(2.8, 12.0);

    // 3. Render every destination pixel with 4×4 supersampling where needed.
    let mut px = vec![0u8; n * n * 4];
    for y_top in 0..n {
        let y_bot = n - 1 - y_top;
        for x in 0..n {
            let fx = x as f32 + 0.5;
            let fy = y_top as f32 + 0.5;
            let dist = sd_round_box(fx - nf * 0.5, fy - nf * 0.5, plate_hw, plate_hh, plate_r);
            let plate_alpha = (0.5 - dist).clamp(0.0, 1.0);
            if plate_alpha <= 0.002 {
                continue;
            }

            // Dark plate (#0F1520) with subtle 1 px rim (#334155) so edges stay crisp on dark AND light taskbars.
            let mut rgb = [15.0_f32, 21.0_f32, 32.0_f32];
            if dist > -1.35 {
                let rim = ((dist + 1.35) / 1.35).clamp(0.0, 1.0) * 0.65;
                blend_over_rgb(&mut rgb, (0x3A, 0x49, 0x5E), rim);
            }

            // Text (4×4 supersampled grayscale ink mask -> razor-sharp uniform strokes).
            if let (Some((mask, mw, mh, _)), Some((dx0, dy0, sc, ix0, iy0, ix1, iy1))) =
                (&text_data, text_map)
            {
                let mut sum = 0.0_f32;
                for sy in 0..4 {
                    let py = y_top as f32 + (sy as f32 + 0.5) * 0.25;
                    let my = iy0 + (py - dy0) / sc;
                    if my < iy0 - 0.5 || my > iy1 + 0.5 {
                        continue;
                    }
                    for sx in 0..4 {
                        let px_f = x as f32 + (sx as f32 + 0.5) * 0.25;
                        let mx = ix0 + (px_f - dx0) / sc;
                        if mx >= ix0 - 0.5 && mx <= ix1 + 0.5 {
                            sum += sample_mask(mask, *mw, *mh, mx, my);
                        }
                    }
                }
                let cov = (sum / 16.0).clamp(0.0, 1.0);
                if cov > 0.01 {
                    // Slight optical boldness lift keeps thin diagonals crisp at 16–20 px.
                    let lifted = cov.powf(0.82);
                    blend_over_rgb(&mut rgb, (0xFF, 0xFF, 0xFF), lifted);
                }
            }

            if let Some(down) = spec.net_arrow_down {
                // Symmetrical SDF arrow (4×4 supersampled for smooth clean edges).
                if fy >= arrow_top - 1.5 && fy <= arrow_bot + 1.5 {
                    let mut hits = 0.0_f32;
                    for sy in 0..4 {
                        let py = y_top as f32 + (sy as f32 + 0.5) * 0.25;
                        for sx in 0..4 {
                            let px_f = x as f32 + (sx as f32 + 0.5) * 0.25;
                            let ad = sd_sym_arrow(
                                px_f,
                                py,
                                nf * 0.5,
                                arrow_top,
                                arrow_bot,
                                arrow_hw,
                                down,
                            );
                            hits += (0.5 - ad).clamp(0.0, 1.0);
                        }
                    }
                    let cov = hits / 16.0;
                    if cov > 0.01 {
                        blend_over_rgb(&mut rgb, (ar, ag, ab), cov);
                    }
                }
            } else {
                // Crisp pixel-aligned bottom capacity bar inside the plate.
                let cov_y = ((fy - bar_top).min(bar_bot - fy) + 0.5).clamp(0.0, 1.0);
                let cov_x = ((fx - bar_l).min(bar_r - fx) + 0.5).clamp(0.0, 1.0);
                let track_cov = cov_x * cov_y;
                if track_cov > 0.01 {
                    blend_over_rgb(&mut rgb, (0x29, 0x35, 0x48), track_cov);
                    if spec.bar_frac > 0.0 {
                        let fill_cov_x = ((fx - bar_l).min(bar_fill_r - fx) + 0.5).clamp(0.0, 1.0);
                        let fill_cov = fill_cov_x * cov_y;
                        if fill_cov > 0.01 {
                            blend_over_rgb(&mut rgb, (ar, ag, ab), fill_cov);
                        }
                    }
                }
            }

            // Output **premultiplied** BGRA so Win32 Shell blends rounded edges cleanly
            // on both dark and light taskbars with zero halo.
            let a_u8 = (plate_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
            let pm = a_u8 as f32 / 255.0;
            let idx = (y_bot * n + x) * 4;
            px[idx] = (rgb[2] * pm).round().clamp(0.0, 255.0) as u8;
            px[idx + 1] = (rgb[1] * pm).round().clamp(0.0, 255.0) as u8;
            px[idx + 2] = (rgb[0] * pm).round().clamp(0.0, 255.0) as u8;
            px[idx + 3] = a_u8;
        }
    }
    px
}

/// Renders a crisp 16×16 bottom-up BGRA numeric metric icon (kept for backwards compatibility).
pub fn render_metric_icon_bgra(spec: &MetricIconSpec) -> Vec<u8> {
    render_metric_icon_bgra_sized(spec, MINI_GAUGE_SIZE)
}

/// Renders a `size × size` top-down **unmultiplied** RGBA buffer matching
/// [`render_metric_icon_bgra_sized`] for sharp UI previews inside `Customize -> Tray`.
pub fn render_metric_icon_rgba_preview_sized(spec: &MetricIconSpec, size: usize) -> Vec<u8> {
    let n = size.clamp(16, 64);
    let bgra = render_metric_icon_bgra_sized(spec, n);
    let mut rgba = vec![0u8; n * n * 4];
    for y_top in 0..n {
        let src_y = n - 1 - y_top;
        for x in 0..n {
            let si = (src_y * n + x) * 4;
            let di = (y_top * n + x) * 4;
            let a = bgra[si + 3];
            if a == 0 {
                continue;
            }
            let (r, g, b) = if a == 255 {
                (bgra[si + 2], bgra[si + 1], bgra[si])
            } else {
                let inv = 255.0 / a as f32;
                (
                    (bgra[si + 2] as f32 * inv).round().clamp(0.0, 255.0) as u8,
                    (bgra[si + 1] as f32 * inv).round().clamp(0.0, 255.0) as u8,
                    (bgra[si] as f32 * inv).round().clamp(0.0, 255.0) as u8,
                )
            };
            rgba[di] = r;
            rgba[di + 1] = g;
            rgba[di + 2] = b;
            rgba[di + 3] = a;
        }
    }
    rgba
}

/// Renders a 16×16 top-down RGBA buffer matching [`render_metric_icon_bgra`].
pub fn render_metric_icon_rgba_preview(spec: &MetricIconSpec) -> Vec<u8> {
    render_metric_icon_rgba_preview_sized(spec, MINI_GAUGE_SIZE)
}

/// Renders a symmetrical `size × size` bottom-up premultiplied BGRA buffer
/// showing dual vertical CPU/RAM bars.
pub fn render_mini_gauge_bgra_sized(cpu_pct: u8, ram_pct: u8, size: usize) -> Vec<u8> {
    let n = size.clamp(16, 64);
    let nf = n as f32;
    let mut px = vec![0u8; n * n * 4];
    let plate_r = (nf * 0.19).clamp(2.5, 11.0);

    let pad_x = (nf * 0.18).round().max(2.0);
    let pad_y = (nf * 0.16).round().max(2.0);
    let gap = (nf * 0.14).round().max(2.0);
    let inner_w = (nf - pad_x * 2.0 - gap).max(2.0);
    let bar_w = (inner_w * 0.5).floor().max(2.0);
    let used_w = bar_w * 2.0 + gap;
    let left_x0 = (nf - used_w) * 0.5;
    let right_x0 = left_x0 + bar_w + gap;
    let bar_t = pad_y;
    let bar_b = nf - pad_y;
    let bar_h = (bar_b - bar_t).max(1.0);

    let bar_color = |pct: u8, warn: u8, hot: u8, base: (u8, u8, u8)| -> (u8, u8, u8) {
        if pct >= hot {
            (0xFF, 0x45, 0x3A)
        } else if pct >= warn {
            (0xFB, 0xBF, 0x24)
        } else {
            base
        }
    };
    let cpu_col = bar_color(cpu_pct.min(100), 60, 85, (0x38, 0xBD, 0xF8));
    let ram_col = bar_color(ram_pct.min(100), 70, 88, (0xA8, 0x55, 0xF7));
    let cpu_top = bar_b - bar_h * (cpu_pct.min(100) as f32 / 100.0);
    let ram_top = bar_b - bar_h * (ram_pct.min(100) as f32 / 100.0);

    for y_top in 0..n {
        let y_bot = n - 1 - y_top;
        for x in 0..n {
            let fx = x as f32 + 0.5;
            let fy = y_top as f32 + 0.5;
            let dist = sd_round_box(fx - nf * 0.5, fy - nf * 0.5, nf * 0.5, nf * 0.5, plate_r);
            let plate_alpha = (0.5 - dist).clamp(0.0, 1.0);
            if plate_alpha <= 0.002 {
                continue;
            }
            let mut rgb = [15.0_f32, 21.0_f32, 32.0_f32];
            if dist > -1.35 {
                let rim = ((dist + 1.35) / 1.35).clamp(0.0, 1.0) * 0.65;
                blend_over_rgb(&mut rgb, (0x3A, 0x49, 0x5E), rim);
            }
            let cov_y = ((fy - bar_t).min(bar_b - fy) + 0.5).clamp(0.0, 1.0);
            if cov_y > 0.01 {
                for (bx0, fill_top, col) in [
                    (left_x0, cpu_top, cpu_col),
                    (right_x0, ram_top, ram_col),
                ] {
                    let cov_x = ((fx - bx0).min(bx0 + bar_w - fx) + 0.5).clamp(0.0, 1.0);
                    let tc = cov_x * cov_y;
                    if tc > 0.01 {
                        blend_over_rgb(&mut rgb, (0x29, 0x35, 0x48), tc);
                        let fc = cov_x * ((fy - fill_top).min(bar_b - fy) + 0.5).clamp(0.0, 1.0);
                        if fc > 0.01 {
                            blend_over_rgb(&mut rgb, col, fc);
                        }
                    }
                }
            }
            let a_u8 = (plate_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
            let pm = a_u8 as f32 / 255.0;
            let idx = (y_bot * n + x) * 4;
            px[idx] = (rgb[2] * pm).round().clamp(0.0, 255.0) as u8;
            px[idx + 1] = (rgb[1] * pm).round().clamp(0.0, 255.0) as u8;
            px[idx + 2] = (rgb[0] * pm).round().clamp(0.0, 255.0) as u8;
            px[idx + 3] = a_u8;
        }
    }
    px
}

/// Renders a 16×16 bottom-up BGRA pixel buffer showing dual vertical CPU/RAM bars.
pub fn render_mini_gauge_bgra(cpu_pct: u8, ram_pct: u8) -> Vec<u8> {
    render_mini_gauge_bgra_sized(cpu_pct, ram_pct, MINI_GAUGE_SIZE)
}

struct ActiveTrayIcon {
    metric: TrayMetric,
    icon_id: u32,
    key: TrayIconKey,
    owned_hicon: usize,
}

impl ActiveTrayIcon {
    fn destroy_owned(&mut self) {
        let h = self.owned_hicon as HICON;
        self.owned_hicon = 0;
        if !h.is_null() {
            // SAFETY: `h` was allocated with `CreateIconIndirect` and freed once.
            unsafe {
                DestroyIcon(h);
            }
        }
    }
}

struct SharedState {
    main_hwnd: isize,
    state: Mutex<TrayState>,
    events: Mutex<VecDeque<TrayEvent>>,
    taskbar_created_msg: AtomicUsize,
    show_existing_msg: AtomicUsize,
    /// Currently installed independent tray icons (with owned `HICON` handles).
    active_icons: Mutex<Vec<ActiveTrayIcon>>,
    /// Bounded coalescing queue for custom floating desktop alert popups.
    banners: Mutex<BannerQueue>,
    /// Last OS banner delivery result shown in Customize -> Alerts.
    last_banner_status: Mutex<Option<String>>,
    on_event: Box<dyn Fn() + Send + Sync>,
}

impl SharedState {
    fn set_banner_status(&self, msg: String) {
        if let Ok(mut g) = self.last_banner_status.lock() {
            *g = Some(msg);
        }
        (self.on_event)();
    }

    fn push_event(&self, event: TrayEvent) {
        if let Ok(mut queue) = self.events.lock() {
            queue.push_back(event);
        }
        (self.on_event)();
    }

    fn take_events(&self) -> Vec<TrayEvent> {
        let Ok(mut queue) = self.events.lock() else {
            return Vec::new();
        };
        queue.drain(..).collect()
    }

    fn current_state(&self) -> TrayState {
        self.state.lock().map(|g| *g).unwrap_or_default()
    }

    fn update_state(&self, next: TrayState) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        if *guard == next {
            return false;
        }
        *guard = next;
        true
    }
}

/// Safe handle retained by `garud-ui` for communicating with the Win32 tray thread.
pub struct TrayController {
    shared: Arc<SharedState>,
    helper_hwnd: isize,
    thread: Option<JoinHandle<()>>,
}

impl TrayController {
    /// Updates the tray tooltip and context-menu state (no-op if unchanged).
    pub fn set_state(&self, state: TrayState) {
        if self.shared.update_state(state) && self.helper_hwnd != 0 {
            // SAFETY: `helper_hwnd` is the tray helper window owned by this controller;
            // posting `WM_APP_UPDATE_TIP` is thread-safe.
            unsafe {
                PostMessageW(self.helper_hwnd as HWND, WM_APP_UPDATE_TIP, 0, 0);
            }
        }
    }

    /// Queues a transient OS desktop balloon on the persistent user-session tray icon.
    /// Bursts coalesce cleanly since Windows displays only one balloon at a time.
    pub fn show_banner(&self, title: &str, body: &str, severity: BannerSeverity) {
        let title = title.trim();
        let body = body.trim();
        if title.is_empty() && body.is_empty() {
            return;
        }
        if let Ok(mut q) = self.shared.banners.lock() {
            q.push(TrayBanner {
                title: title.to_string(),
                body: body.to_string(),
                severity,
            });
        }
        if self.helper_hwnd != 0 {
            // SAFETY: posting `WM_APP_SHOW_BANNER` to our helper HWND is thread-safe.
            unsafe {
                PostMessageW(self.helper_hwnd as HWND, WM_APP_SHOW_BANNER, 0, 0);
            }
        }
    }

    /// Drains any pending tray or global-hotkey events in FIFO order.
    pub fn take_events(&self) -> Vec<TrayEvent> {
        self.shared.take_events()
    }

    /// Returns the most recent Win32 OS banner delivery diagnostic line.
    pub fn last_banner_status(&self) -> Option<String> {
        self.shared.last_banner_status.lock().ok()?.clone()
    }

    /// Hides the main application window to the system tray.
    pub fn hide_main_window(&self) {
        let hwnd = self.shared.main_hwnd as HWND;
        if hwnd.is_null() {
            return;
        }
        // SAFETY: `hwnd` is the application's top-level window handle.
        unsafe {
            if IsWindow(hwnd) != 0 {
                ShowWindow(hwnd, SW_HIDE);
            }
        }
    }

    /// Restores and focuses the main application window.
    pub fn show_main_window(&self) {
        show_and_focus(self.shared.main_hwnd as HWND);
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        if self.helper_hwnd != 0 {
            // SAFETY: `WM_CLOSE` triggers `DestroyWindow` on the owning thread,
            // which runs `UnregisterHotKey`, `NIM_DELETE`, and `PostQuitMessage`.
            unsafe {
                PostMessageW(self.helper_hwnd as HWND, WM_CLOSE, 0, 0);
            }
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn fill_tip(buf: &mut [u16; 128], text: &str) {
    buf.fill(0);
    for (dst, ch) in buf.iter_mut().take(127).zip(text.encode_utf16()) {
        *dst = ch;
    }
}

fn show_and_focus(hwnd: HWND) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: checks window liveness before restoring/showing and foregrounding.
    unsafe {
        if IsWindow(hwnd) == 0 {
            return;
        }
        if IsIconic(hwnd) != 0 || IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_RESTORE);
        } else {
            ShowWindow(hwnd, SW_SHOW);
        }
        SetForegroundWindow(hwnd);
    }
}

fn toggle_main_window(hwnd: HWND, shared: &SharedState) {
    if hwnd.is_null() {
        return;
    }
    // SAFETY: checks live visibility state before hiding or restoring.
    let should_hide = unsafe { IsWindow(hwnd) != 0 && IsWindowVisible(hwnd) != 0 && IsIconic(hwnd) == 0 };
    if should_hide {
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
    } else {
        show_and_focus(hwnd);
        shared.push_event(TrayEvent::ShowWindow);
    }
}

fn load_app_tray_icon_for_hwnd(hwnd: HWND) -> HICON {
    // SAFETY: loads icon resource ID 1 embedded by `build.rs` into the executable.
    unsafe {
        let hinst = GetModuleHandleW(ptr::null());
        let size = os_tray_icon_size_for_hwnd(hwnd) as i32;
        let h = LoadImageW(
            hinst,
            EMBEDDED_ICON_ID as *const u16,
            IMAGE_ICON,
            size,
            size,
            LR_SHARED,
        );
        if !h.is_null() {
            return h as HICON;
        }
        LoadIconW(hinst, EMBEDDED_ICON_ID as *const u16)
    }
}

fn load_app_tray_icon() -> HICON {
    load_app_tray_icon_for_hwnd(ptr::null_mut())
}

fn build_nid_for(
    hwnd: HWND,
    icon_id: u32,
    icon: HICON,
    tip: &str,
    include_icon_and_msg: bool,
) -> NOTIFYICONDATAW {
    // SAFETY: `NOTIFYICONDATAW` is a plain C struct where zero is valid for unused fields.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = icon_id;
    nid.uFlags = NIF_TIP;
    if include_icon_and_msg {
        nid.uFlags |= NIF_ICON | NIF_MESSAGE;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = icon;
    }
    fill_tip(&mut nid.szTip, tip);
    nid
}

fn create_icon_from_bgra(bgra: &[u8], size: usize) -> HICON {
    let n = size.clamp(16, 64) as i32;
    if bgra.len() != (n * n * 4) as usize {
        return ptr::null_mut();
    }
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: n,
            biHeight: n,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..unsafe { std::mem::zeroed() }
        },
        bmiColors: [unsafe { std::mem::zeroed() }; 1],
    };
    let mut bits: *mut c_void = ptr::null_mut();
    // SAFETY: creates an `n × n` 32-bpp DIB section and copies our exact BGRA slice.
    let color_bmp: HBITMAP = unsafe {
        CreateDIBSection(ptr::null_mut(), &bmi, DIB_RGB_COLORS, &mut bits, ptr::null_mut(), 0)
    };
    if color_bmp.is_null() || bits.is_null() {
        if !color_bmp.is_null() {
            unsafe {
                DeleteObject(color_bmp as _);
            }
        }
        return ptr::null_mut();
    }
    unsafe {
        ptr::copy_nonoverlapping(bgra.as_ptr(), bits.cast::<u8>(), bgra.len());
    }
    // 1-bpp monochrome AND mask rows are word-aligned (16-bit stride).
    let mask_stride = (((n as usize) + 15) / 16) * 2;
    let mask_bytes = vec![0u8; mask_stride * (n as usize)];
    let mask_bmp: HBITMAP = unsafe { CreateBitmap(n, n, 1, 1, mask_bytes.as_ptr().cast()) };
    let info = ICONINFO {
        fIcon: 1,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    // SAFETY: `CreateIconIndirect` copies bitmap data, so both bitmaps are freed right after.
    let hicon = unsafe { CreateIconIndirect(&info) };
    unsafe {
        if !mask_bmp.is_null() {
            DeleteObject(mask_bmp as _);
        }
        DeleteObject(color_bmp as _);
    }
    hicon
}

fn create_dynamic_icon(hwnd: HWND, st: &TrayState, key: &TrayIconKey) -> HICON {
    let size = os_tray_icon_size_for_hwnd(hwnd);
    match key {
        TrayIconKey::Eagle => ptr::null_mut(),
        TrayIconKey::MiniGauge(c, r) => {
            create_icon_from_bgra(&render_mini_gauge_bgra_sized(*c, *r, size), size)
        }
        TrayIconKey::Metric { metric, .. } => {
            let spec = styled_metric_spec(st, *metric);
            create_icon_from_bgra(&render_metric_icon_bgra_sized(&spec, size), size)
        }
    }
}

fn remove_all_tray_icons(hwnd: HWND, shared: &SharedState) {
    if let Ok(mut list) = shared.active_icons.lock() {
        for mut item in list.drain(..) {
            let nid = build_nid_for(hwnd, item.icon_id, ptr::null_mut(), "", false);
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            item.destroy_owned();
        }
    }
}

fn add_tray_icon(hwnd: HWND, shared: &SharedState) {
    remove_all_tray_icons(hwnd, shared);
    let st = shared.current_state();
    let enabled = st.enabled_metrics();
    let mut installed = Vec::with_capacity(enabled.len());
    for metric in enabled {
        let icon_id = metric.tray_icon_id();
        let key = st.icon_key_for(metric);
        let (icon, owned_hicon) = if key != TrayIconKey::Eagle {
            let h = create_dynamic_icon(shared.main_hwnd as HWND, &st, &key);
            if !h.is_null() {
                (h, h as usize)
            } else {
                (load_app_tray_icon_for_hwnd(shared.main_hwnd as HWND), 0)
            }
        } else {
            (load_app_tray_icon_for_hwnd(shared.main_hwnd as HWND), 0)
        };
        let tip = st.tooltip_for(metric);
        let nid = build_nid_for(hwnd, icon_id, icon, &tip, true);
        let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
        if added == 0 {
            let err = std::io::Error::last_os_error();
            eprintln!("garud-tray: NIM_ADD failed for {} ({err})", metric.label());
        }
        installed.push(ActiveTrayIcon {
            metric,
            icon_id,
            key,
            owned_hicon,
        });
    }
    if let Ok(mut list) = shared.active_icons.lock() {
        *list = installed;
    }
}

fn update_tray_tip(hwnd: HWND, shared: &SharedState) {
    let st = shared.current_state();
    ALERT_POPUP.with(|slot| {
        if let Some(p) = slot.borrow().as_ref() {
            p.update_config(st.popup_config);
        }
    });
    let enabled = st.enabled_metrics();
    let Ok(mut list) = shared.active_icons.lock() else {
        return;
    };

    let mut i = 0;
    while i < list.len() {
        if !enabled.contains(&list[i].metric) {
            let mut removed = list.remove(i);
            let nid = build_nid_for(hwnd, removed.icon_id, ptr::null_mut(), "", false);
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
            }
            removed.destroy_owned();
        } else {
            i += 1;
        }
    }

    for metric in enabled {
        let icon_id = metric.tray_icon_id();
        let wanted_key = st.icon_key_for(metric);
        let tip = st.tooltip_for(metric);
        if let Some(existing) = list.iter_mut().find(|a| a.metric == metric) {
            if existing.key != wanted_key {
                if wanted_key != TrayIconKey::Eagle {
                    let h = create_dynamic_icon(shared.main_hwnd as HWND, &st, &wanted_key);
                    if !h.is_null() {
                        let mut nid = build_nid_for(hwnd, icon_id, h, &tip, false);
                        nid.uFlags |= NIF_ICON;
                        nid.hIcon = h;
                        unsafe {
                            Shell_NotifyIconW(NIM_MODIFY, &nid);
                        }
                        existing.destroy_owned();
                        existing.owned_hicon = h as usize;
                        existing.key = wanted_key;
                        continue;
                    }
                }
                let shared_icon = load_app_tray_icon_for_hwnd(shared.main_hwnd as HWND);
                let mut nid = build_nid_for(hwnd, icon_id, shared_icon, &tip, false);
                nid.uFlags |= NIF_ICON;
                nid.hIcon = shared_icon;
                unsafe {
                    Shell_NotifyIconW(NIM_MODIFY, &nid);
                }
                existing.destroy_owned();
                existing.key = wanted_key;
            } else {
                let nid = build_nid_for(hwnd, icon_id, ptr::null_mut(), &tip, false);
                unsafe {
                    Shell_NotifyIconW(NIM_MODIFY, &nid);
                }
            }
        } else {
            let (icon, owned_hicon) = if wanted_key != TrayIconKey::Eagle {
                let h = create_dynamic_icon(shared.main_hwnd as HWND, &st, &wanted_key);
                if !h.is_null() {
                    (h, h as usize)
                } else {
                    (load_app_tray_icon_for_hwnd(shared.main_hwnd as HWND), 0)
                }
            } else {
                (load_app_tray_icon_for_hwnd(shared.main_hwnd as HWND), 0)
            };
            let nid = build_nid_for(hwnd, icon_id, icon, &tip, true);
            let added = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };
            if added == 0 {
                let err = std::io::Error::last_os_error();
                eprintln!("garud-tray: NIM_ADD failed for {} ({err})", metric.label());
            }
            list.push(ActiveTrayIcon {
                metric,
                icon_id,
                key: wanted_key,
                owned_hicon,
            });
        }
    }
}

fn flush_banner_queue(_hwnd: HWND, shared: &SharedState, force_after_dismiss: bool) {
    if popup::is_fullscreen_busy() {
        let has_pending = shared
            .banners
            .lock()
            .map(|q| !q.items.is_empty())
            .unwrap_or(false);
        if has_pending {
            if let Ok(mut q) = shared.banners.lock() {
                q.items.clear();
                q.mark_dismissed();
            }
            shared.set_banner_status(
                "Suppressed while a fullscreen app or presentation is active".to_string(),
            );
        }
        return;
    }

    let (next, extra_queued) = match shared.banners.lock() {
        Ok(mut q) => {
            let n = q.take_next_if_ready(unix_now_ms(), force_after_dismiss);
            let rem = q.items.len();
            (n, rem)
        }
        Err(_) => (None, 0),
    };
    let Some(banner) = next else {
        return;
    };

    let cfg = shared.current_state().popup_config;
    let shown = ALERT_POPUP.with(|slot| {
        let guard = slot.borrow();
        if let Some(popup) = guard.as_ref() {
            popup.show(banner.clone(), extra_queued, cfg);
            true
        } else {
            false
        }
    });
    if shown {
        shared.set_banner_status(
            "Popup shown (independent window · bypasses Windows Do Not Disturb)".to_string(),
        );
    } else {
        if let Ok(mut q) = shared.banners.lock() {
            q.mark_dismissed();
        }
        shared.set_banner_status("Alert popup window unavailable".to_string());
    }
}

fn remove_tray_icon(hwnd: HWND, shared: &SharedState) {
    remove_all_tray_icons(hwnd, shared);
}

fn show_context_menu(helper_hwnd: HWND, shared: &SharedState) {
    let state = shared.current_state();
    // SAFETY: standard Win32 popup menu flow with `TPM_RETURNCMD` and `DestroyMenu`.
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let open_w = to_wide_nul("Open Garud");
        AppendMenuW(menu, MF_STRING, CMD_OPEN, open_w.as_ptr());

        let mut fw_flags = MF_STRING;
        if state.enforcement_checked() {
            fw_flags |= MF_CHECKED;
        } else {
            fw_flags |= MF_UNCHECKED;
        }
        if !state.enforcement_enabled_in_menu() {
            fw_flags |= MF_GRAYED;
        }
        let fw_w = to_wide_nul("Firewall Enforcement");
        AppendMenuW(menu, fw_flags, CMD_TOGGLE_ENFORCEMENT, fw_w.as_ptr());

        let mut pause_flags = MF_STRING
            | if state.monitoring_paused {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };
        if !state.online {
            pause_flags |= MF_GRAYED;
        }
        let pause_w = to_wide_nul("Pause Monitoring");
        AppendMenuW(menu, pause_flags, CMD_TOGGLE_PAUSE_MONITORING, pause_w.as_ptr());

        let gauge_flags = MF_STRING | if state.mini_gauge { MF_CHECKED } else { MF_UNCHECKED };
        let gauge_w = to_wide_nul("Live Mini-Gauge Icon");
        AppendMenuW(menu, gauge_flags, CMD_TOGGLE_MINI_GAUGE, gauge_w.as_ptr());

        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());

        let quit_w = to_wide_nul("Quit Garud");
        AppendMenuW(menu, MF_STRING, CMD_QUIT, quit_w.as_ptr());

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        // Required so clicking outside dismisses the tray popup menu properly.
        SetForegroundWindow(helper_hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            helper_hwnd,
            ptr::null(),
        ) as usize;
        PostMessageW(helper_hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);

        match cmd {
            CMD_OPEN => {
                show_and_focus(shared.main_hwnd as HWND);
                shared.push_event(TrayEvent::ShowWindow);
            }
            CMD_TOGGLE_ENFORCEMENT => {
                if state.enforcement_enabled_in_menu() {
                    shared.push_event(TrayEvent::ToggleEnforcement);
                }
            }
            CMD_TOGGLE_PAUSE_MONITORING => {
                if state.online {
                    shared.push_event(TrayEvent::TogglePauseMonitoring);
                }
            }
            CMD_TOGGLE_MINI_GAUGE => {
                shared.push_event(TrayEvent::ToggleMiniGauge);
            }
            CMD_QUIT => {
                shared.push_event(TrayEvent::Quit);
                // Wake the main window even if it is currently hidden to tray.
                if shared.main_hwnd != 0 {
                    PostMessageW(shared.main_hwnd as HWND, WM_CLOSE, 0, 0);
                }
            }
            _ => {}
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        // SAFETY: `lparam` points to `CREATESTRUCTW` during `WM_NCCREATE`.
        let cs = unsafe { &*(lparam as *const CREATESTRUCTW) };
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
        }
        return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
    }

    // SAFETY: `GWLP_USERDATA` holds the `Arc<SharedState>` raw pointer installed
    // in `WM_NCCREATE` and released strictly in `WM_DESTROY`.
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *const SharedState;
    if !ptr.is_null() {
        let shared = unsafe { &*ptr };
        let taskbar_created = shared.taskbar_created_msg.load(Ordering::Acquire) as u32;
        if taskbar_created != 0 && msg == taskbar_created {
            add_tray_icon(hwnd, shared);
            return 0;
        }
        let show_existing = shared.show_existing_msg.load(Ordering::Acquire) as u32;
        if show_existing != 0 && msg == show_existing {
            show_and_focus(shared.main_hwnd as HWND);
            shared.push_event(TrayEvent::ShowWindow);
            return 0;
        }
        match msg {
            WM_APP_TRAY => {
                let event = (lparam as u32) & 0xFFFF;
                let clicked_metric =
                    TrayMetric::from_icon_id(wparam as u32).unwrap_or(TrayMetric::Eagle);
                match event {
                    WM_LBUTTONUP => {
                        if clicked_metric == TrayMetric::Eagle {
                            toggle_main_window(shared.main_hwnd as HWND, shared);
                        } else {
                            show_and_focus(shared.main_hwnd as HWND);
                            shared.push_event(TrayEvent::OpenMetricTab(clicked_metric));
                        }
                        return 0;
                    }
                    WM_LBUTTONDBLCLK => {
                        show_and_focus(shared.main_hwnd as HWND);
                        if clicked_metric == TrayMetric::Eagle {
                            shared.push_event(TrayEvent::ShowWindow);
                        } else {
                            shared.push_event(TrayEvent::OpenMetricTab(clicked_metric));
                        }
                        return 0;
                    }
                    WM_RBUTTONUP => {
                        show_context_menu(hwnd, shared);
                        return 0;
                    }
                    _ => {}
                }
            }
            WM_APP_UPDATE_TIP => {
                update_tray_tip(hwnd, shared);
                return 0;
            }
            WM_DPICHANGED => {
                add_tray_icon(hwnd, shared);
                return 0;
            }
            WM_APP_SHOW_BANNER => {
                flush_banner_queue(hwnd, shared, false);
                return 0;
            }
            WM_APP_POPUP_CLICK => {
                if let Ok(mut q) = shared.banners.lock() {
                    q.mark_dismissed();
                }
                shared.set_banner_status("Popup clicked — opened Garud".to_string());
                show_and_focus(shared.main_hwnd as HWND);
                shared.push_event(TrayEvent::ShowWindow);
                flush_banner_queue(hwnd, shared, true);
                return 0;
            }
            WM_APP_POPUP_DISMISSED => {
                if let Ok(mut q) = shared.banners.lock() {
                    q.mark_dismissed();
                }
                shared.set_banner_status("Popup dismissed".to_string());
                flush_banner_queue(hwnd, shared, true);
                return 0;
            }
            WM_HOTKEY => {
                match wparam as i32 {
                    HOTKEY_SUMMON_ID => {
                        show_and_focus(shared.main_hwnd as HWND);
                        shared.push_event(TrayEvent::ShowWindow);
                        return 0;
                    }
                    HOTKEY_TOGGLE_ID => {
                        toggle_main_window(shared.main_hwnd as HWND, shared);
                        return 0;
                    }
                    HOTKEY_PIN_ID => {
                        show_and_focus(shared.main_hwnd as HWND);
                        shared.push_event(TrayEvent::QuickPin);
                        return 0;
                    }
                    _ => {}
                }
            }
            WM_CLOSE => {
                // SAFETY: destroys the helper window so `WM_DESTROY` cleans up resources.
                unsafe {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            WM_DESTROY => {
                ALERT_POPUP.with(|slot| {
                    if let Some(mut p) = slot.borrow_mut().take() {
                        p.destroy();
                    }
                });
                // SAFETY: unregister all hotkeys, remove tray icon, release `Arc`, quit loop.
                unsafe {
                    UnregisterHotKey(hwnd, HOTKEY_SUMMON_ID);
                    UnregisterHotKey(hwnd, HOTKEY_TOGGLE_ID);
                    UnregisterHotKey(hwnd, HOTKEY_PIN_ID);
                    remove_tray_icon(hwnd, shared);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    drop(Arc::from_raw(ptr));
                    PostQuitMessage(0);
                }
                return 0;
            }
            _ => {}
        }
    }

    // SAFETY: forward all unhandled messages to default window procedure.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Starts the hidden tray helper thread and registers `Win+Ctrl+G`.
///
/// `on_event` is invoked whenever an event is pushed to the queue so `garud-ui`
/// can wake its event loop via `egui::Context::request_repaint()`.
pub fn start(
    main_hwnd_raw: isize,
    on_event: impl Fn() + Send + Sync + 'static,
) -> Option<TrayController> {
    if main_hwnd_raw == 0 {
        return None;
    }

    let shared = Arc::new(SharedState {
        main_hwnd: main_hwnd_raw,
        state: Mutex::new(TrayState::default()),
        events: Mutex::new(VecDeque::new()),
        taskbar_created_msg: AtomicUsize::new(0),
        show_existing_msg: AtomicUsize::new(0),
        active_icons: Mutex::new(Vec::new()),
        banners: Mutex::new(BannerQueue::default()),
        last_banner_status: Mutex::new(None),
        on_event: Box::new(on_event),
    });

    let thread_shared = Arc::clone(&shared);
    let (ready_tx, ready_rx) = mpsc::sync_channel::<isize>(1);

    let handle = thread::Builder::new()
        .name("garud-tray".into())
        .spawn(move || {
            let class_name = to_wide_nul("GarudTrayHelperWindow");
            let taskbar_name = to_wide_nul("TaskbarCreated");
            // SAFETY: registers a hidden top-level helper class (NOT `HWND_MESSAGE`)
            // so Windows delivers `TaskbarCreated` broadcasts after Explorer restarts.
            let hinst = unsafe { GetModuleHandleW(ptr::null()) };
            let tb_msg = unsafe { RegisterWindowMessageW(taskbar_name.as_ptr()) };
            let show_name = to_wide_nul(SHOW_EXISTING_MSG);
            let show_msg = unsafe { RegisterWindowMessageW(show_name.as_ptr()) };
            thread_shared
                .taskbar_created_msg
                .store(tb_msg as usize, Ordering::Release);
            thread_shared
                .show_existing_msg
                .store(show_msg as usize, Ordering::Release);

            let mut wc: WNDCLASSW = unsafe { std::mem::zeroed() };
            wc.lpfnWndProc = Some(tray_wnd_proc);
            wc.hInstance = hinst;
            wc.lpszClassName = class_name.as_ptr();
            // Ignoring class-already-registered error keeps restarts safe.
            unsafe {
                RegisterClassW(&wc);
            }

            let raw_state = Arc::into_raw(Arc::clone(&thread_shared)) as *const c_void;
            let title = to_wide_nul("Garud Tray");
            let hwnd = unsafe {
                CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    title.as_ptr(),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    hinst,
                    raw_state,
                )
            };
            if hwnd.is_null() {
                unsafe {
                    drop(Arc::from_raw(raw_state as *const SharedState));
                }
                let _ = ready_tx.send(0);
                return;
            }

            // Allow Explorer's `TaskbarCreated` broadcast and non-elevated second-launch
            // focus messages even if `garud-ui.exe` is run elevated (UIPI).
            unsafe {
                if tb_msg != 0 {
                    ChangeWindowMessageFilterEx(hwnd, tb_msg, MSGFLT_ALLOW, ptr::null_mut());
                }
                if show_msg != 0 {
                    ChangeWindowMessageFilterEx(hwnd, show_msg, MSGFLT_ALLOW, ptr::null_mut());
                }
            }

            add_tray_icon(hwnd, &thread_shared);

            let click_hwnd = hwnd as isize;
            let dismiss_hwnd = hwnd as isize;
            let app_icon = load_app_tray_icon();
            let popup_cfg = thread_shared.current_state().popup_config;
            let popup = popup::AlertPopup::create(
                app_icon,
                popup_cfg,
                popup::PopupCallbacks {
                    on_click_open: Box::new(move || unsafe {
                        PostMessageW(click_hwnd as HWND, WM_APP_POPUP_CLICK, 0, 0);
                    }),
                    on_dismissed: Box::new(move || unsafe {
                        PostMessageW(dismiss_hwnd as HWND, WM_APP_POPUP_DISMISSED, 0, 0);
                    }),
                },
            );
            ALERT_POPUP.with(|slot| {
                *slot.borrow_mut() = popup;
            });

            // Register global hotkeys; continue cleanly if another app owns any chord.
            for (id, mods, vk, label) in [
                (HOTKEY_SUMMON_ID, MOD_WIN | MOD_CONTROL | MOD_NOREPEAT, b'G', "Win+Ctrl+G"),
                (HOTKEY_TOGGLE_ID, MOD_WIN | MOD_CONTROL | MOD_NOREPEAT, b'A', "Win+Ctrl+A"),
                (HOTKEY_PIN_ID, MOD_WIN | MOD_ALT | MOD_NOREPEAT, b'P', "Win+Alt+P"),
            ] {
                let hk_ok = unsafe { RegisterHotKey(hwnd, id, mods, u32::from(vk)) };
                if hk_ok == 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(1409) {
                        eprintln!(
                            "garud-tray: {label} is already registered (another app or duplicate Garud instance); continuing without it"
                        );
                    } else {
                        eprintln!(
                            "garud-tray: {label} hotkey unavailable ({err}); continuing without it"
                        );
                    }
                }
            }

            let _ = ready_tx.send(hwnd as isize);

            // Standard Win32 message loop until `WM_DESTROY` posts `WM_QUIT`.
            let mut msg: MSG = unsafe { std::mem::zeroed() };
            unsafe {
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        })
        .ok()?;

    let helper_hwnd = ready_rx.recv().unwrap_or(0);
    if helper_hwnd == 0 {
        let _ = handle.join();
        return None;
    }

    Some(TrayController {
        shared,
        helper_hwnd,
        thread: Some(handle),
    })
}

/// Opens the native Windows Properties dialog for an existing local file path.
///
/// Kept inside `garud-tray` so `garud-ui` retains `#![forbid(unsafe_code)]`.
pub fn open_file_properties(path: &str) -> Result<(), String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("File path is empty.".to_string());
    }
    if trimmed.encode_utf16().any(|u| u == 0) {
        return Err("File path contains an interior NUL byte.".to_string());
    }
    if !std::path::Path::new(trimmed).exists() {
        return Err(format!("File does not exist: {trimmed}"));
    }

    let verb: Vec<u16> = "properties\0".encode_utf16().collect();
    let file: Vec<u16> = trimmed.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `SHELLEXECUTEINFOW` is POD with all pointers valid for the call
    // duration, zero-initialized before populating the required fields.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_INVOKEIDLIST;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.nShow = SW_SHOW;

    // SAFETY: `info` has valid `cbSize` and NUL-terminated UTF-16 `lpVerb`/`lpFile`.
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        return Err(format!(
            "Could not open Properties: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn tooltip_and_menu_state_reflect_offline_bypass_and_enforcement() {
        let offline = TrayState {
            online: false,
            enforcement_enabled: true,
            passive_bypass: false,
            ..Default::default()
        };
        assert_eq!(offline.tooltip(), "Garud — Offline");
        assert!(!offline.enforcement_checked());
        assert!(!offline.enforcement_enabled_in_menu());

        let bypass = TrayState {
            online: true,
            enforcement_enabled: true,
            passive_bypass: true,
            ..Default::default()
        };
        assert_eq!(bypass.tooltip(), "Garud — Passive Bypass (Firewall OFF)");
        assert!(!bypass.enforcement_checked());
        assert!(!bypass.enforcement_enabled_in_menu());

        let on = TrayState {
            online: true,
            enforcement_enabled: true,
            passive_bypass: false,
            ..Default::default()
        };
        assert_eq!(on.tooltip(), "Garud — Firewall ON");
        assert!(on.enforcement_checked());
        assert!(on.enforcement_enabled_in_menu());

        let off = TrayState {
            online: true,
            enforcement_enabled: false,
            passive_bypass: false,
            ..Default::default()
        };
        assert_eq!(off.tooltip(), "Garud — Firewall OFF");
        assert!(!off.enforcement_checked());
        assert!(off.enforcement_enabled_in_menu());

        let paused = TrayState {
            online: true,
            monitoring_paused: true,
            cpu_pct: Some(12),
            ram_pct: Some(50),
            ..Default::default()
        };
        assert!(paused.tooltip().contains("Monitoring Paused"));
    }

    #[test]
    fn event_queue_preserves_order_and_notifies_on_push() {
        let calls = Arc::new(AtomicUsize::new(0));
        let cb_calls = Arc::clone(&calls);
        let shared = SharedState {
            main_hwnd: 1,
            state: Mutex::new(TrayState::default()),
            events: Mutex::new(VecDeque::new()),
            taskbar_created_msg: AtomicUsize::new(0),
            show_existing_msg: AtomicUsize::new(0),
            active_icons: Mutex::new(Vec::new()),
            banners: Mutex::new(BannerQueue::default()),
            last_banner_status: Mutex::new(None),
            on_event: Box::new(move || {
                cb_calls.fetch_add(1, Ordering::AcqRel);
            }),
        };

        shared.push_event(TrayEvent::ShowWindow);
        shared.push_event(TrayEvent::ToggleEnforcement);
        shared.push_event(TrayEvent::Quit);
        assert_eq!(calls.load(Ordering::Acquire), 3);
        assert_eq!(
            shared.take_events(),
            vec![
                TrayEvent::ShowWindow,
                TrayEvent::ToggleEnforcement,
                TrayEvent::Quit
            ]
        );
        assert!(shared.take_events().is_empty());
    }

    #[test]
    fn banner_queue_coalesces_bursts_and_preserves_max_severity() {
        let mut q = BannerQueue::default();
        q.push(TrayBanner {
            title: "First".into(),
            body: "a".into(),
            severity: BannerSeverity::Info,
        });
        let first = q.take_next_if_ready(1_000, false).expect("first banner");
        assert_eq!(first.title, "First");

        // While active inside interval, hold next banner until dismissed or elapsed.
        q.push(TrayBanner {
            title: "Second".into(),
            body: "b".into(),
            severity: BannerSeverity::Warning,
        });
        q.push(TrayBanner {
            title: "Third".into(),
            body: "latest body".into(),
            severity: BannerSeverity::Error,
        });
        assert!(q.take_next_if_ready(1_500, false).is_none());

        q.mark_dismissed();
        let merged = q.take_next_if_ready(1_600, true).expect("coalesced banner");
        assert_eq!(merged.title, "Garud · 2 new alerts");
        assert_eq!(merged.body, "latest body");
        assert_eq!(merged.severity, BannerSeverity::Error);
        assert!(q.take_next_if_ready(5_000, true).is_none());
    }

    #[test]
    fn state_update_reports_only_real_changes() {
        let shared = SharedState {
            main_hwnd: 1,
            state: Mutex::new(TrayState::default()),
            events: Mutex::new(VecDeque::new()),
            taskbar_created_msg: AtomicUsize::new(0),
            show_existing_msg: AtomicUsize::new(0),
            active_icons: Mutex::new(Vec::new()),
            banners: Mutex::new(BannerQueue::default()),
            last_banner_status: Mutex::new(None),
            on_event: Box::new(|| {}),
        };
        let next = TrayState {
            online: true,
            enforcement_enabled: true,
            passive_bypass: false,
            ..TrayState::default()
        };
        assert!(shared.update_state(next));
        assert!(!shared.update_state(next));
        assert_eq!(shared.current_state(), next);
    }

    #[test]
    fn start_zero_hwnd_returns_none() {
        assert!(start(0, || {}).is_none());
    }

    #[test]
    fn open_file_properties_rejects_invalid_paths() {
        assert!(open_file_properties("").is_err());
        assert!(open_file_properties("   ").is_err());
        assert!(open_file_properties("C:\\bad\0path.exe").is_err());
        assert!(open_file_properties(r"Z:\__garud_missing_file_for_test__.exe").is_err());
    }

    #[test]
    fn mini_gauge_quantizes_and_renders_valid_bgra() {
        assert_eq!(quantize_pct(0), 0);
        assert_eq!(quantize_pct(2), 0);
        assert_eq!(quantize_pct(3), 5);
        assert_eq!(quantize_pct(98), 100);
        assert_eq!(quantize_pct(150), 100);

        let px = render_mini_gauge_bgra(50, 90);
        assert_eq!(px.len(), MINI_GAUGE_SIZE * MINI_GAUGE_SIZE * 4);
        // Rounded corners stay transparent (alpha 0).
        assert_eq!(px[3], 0);
        // Interior pixel has full alpha.
        let mid = (8 * MINI_GAUGE_SIZE + 8) * 4;
        assert_eq!(px[mid + 3], 255);

        let st = TrayState {
            online: true,
            enforcement_enabled: true,
            passive_bypass: false,
            cpu_pct: Some(14),
            ram_pct: Some(62),
            net_down_bps: 1_200_000,
            net_up_bps: 80_000,
            mini_gauge: true,
            ..Default::default()
        };
        let tip = st.tooltip();
        assert!(tip.contains("CPU 14%"));
        assert!(tip.contains("RAM 62%"));
        assert!(tip.contains("FW ON"));
        assert_eq!(st.icon_key_for(TrayMetric::Eagle), TrayIconKey::MiniGauge(15, 60));
    }

    #[test]
    fn metric_icon_ids_round_trip_and_default_to_eagle() {
        for m in TrayMetric::ALL_WITH_EAGLE {
            assert_eq!(TrayMetric::from_icon_id(m.tray_icon_id()), Some(m));
        }
        let st = TrayState::default();
        assert_eq!(st.enabled_metrics(), vec![TrayMetric::Eagle]);
        let mut st2 = st;
        st2.online = true;
        st2.cpu_pct = Some(37);
        st2.active_metrics[TrayMetric::Cpu as usize] = true;
        st2.active_metrics[TrayMetric::Ram as usize] = true;
        assert_eq!(
            st2.enabled_metrics(),
            vec![TrayMetric::Eagle, TrayMetric::Cpu, TrayMetric::Ram]
        );
        assert!(st2.tooltip_for(TrayMetric::Cpu).contains("Click to open tab"));
        assert!(st2.tooltip_for(TrayMetric::Cpu).contains("37%"));
    }

    #[test]
    fn metric_icons_render_digits_bars_and_arrows() {
        let st = TrayState {
            online: true,
            cpu_pct: Some(42),
            cpu_temp_c: Some(68),
            gpu0_pct: Some(12),
            gpu0_temp_c: Some(54),
            gpu1_pct: Some(88),
            gpu1_temp_c: Some(79),
            ram_pct: Some(63),
            disk_bps: 12_500_000,
            net_down_bps: 3_400_000,
            net_up_bps: 42_000,
            tray_metric: TrayMetric::Cpu,
            ..Default::default()
        };
        assert_eq!(TrayMetric::from_id("cpu_temp"), TrayMetric::CpuTemp);
        assert_eq!(TrayMetric::from_id("unknown"), TrayMetric::Eagle);

        for metric in TrayMetric::ALL_METRICS {
            let spec = metric_icon_spec(&st, metric);
            assert!(!spec.text.is_empty());
            let bgra = render_metric_icon_bgra(&spec);
            assert_eq!(bgra.len(), MINI_GAUGE_SIZE * MINI_GAUGE_SIZE * 4);
            let rgba = render_metric_icon_rgba_preview(&spec);
            assert_eq!(rgba.len(), MINI_GAUGE_SIZE * MINI_GAUGE_SIZE * 4);
            // Rounded corners stay transparent.
            assert_eq!(rgba[3], 0);
        }

        // Net In/Out carry directional arrow flags.
        assert_eq!(
            metric_icon_spec(&st, TrayMetric::NetIn).net_arrow_down,
            Some(true)
        );
        assert_eq!(
            metric_icon_spec(&st, TrayMetric::NetOut).net_arrow_down,
            Some(false)
        );
        // High GPU load switches bottom bar to coral red.
        assert_eq!(
            styled_metric_spec(&TrayState { icon_style: TrayIconStyle::Mono, ..st }, TrayMetric::Cpu).rgb,
            (0xE6, 0xEA, 0xF2)
        );
        assert_eq!(
            styled_metric_spec(
                &TrayState { icon_style: TrayIconStyle::Accent, icon_rgb_override: Some((1, 2, 3)), ..st },
                TrayMetric::Cpu,
            )
            .rgb,
            (1, 2, 3)
        );
        assert_eq!(
            metric_icon_spec(&st, TrayMetric::Gpu1).rgb,
            (0xFF, 0x45, 0x3A)
        );
        // Default stays Eagle.
        assert_eq!(TrayState::default().tray_metric, TrayMetric::Eagle);
    }

    #[test]
    fn metric_icons_render_dpi_sizes_cleanly() {
        let st = TrayState {
            online: true,
            cpu_pct: Some(74),
            net_down_bps: 4_500_000,
            ..Default::default()
        };
        for &sz in &[16usize, 20, 24, 32] {
            let cpu = metric_icon_spec(&st, TrayMetric::Cpu);
            let bgra = render_metric_icon_bgra_sized(&cpu, sz);
            assert_eq!(bgra.len(), sz * sz * 4);
            let rgba = render_metric_icon_rgba_preview_sized(&cpu, sz);
            assert_eq!(rgba.len(), sz * sz * 4);
            // Corner stays transparent.
            assert_eq!(rgba[3], 0);
            // Contains crisp white digit pixels.
            let white_px = rgba
                .chunks_exact(4)
                .filter(|p| p[0] > 230 && p[1] > 230 && p[2] > 230 && p[3] == 255)
                .count();
            assert!(white_px > 4, "expected crisp white digit pixels at {sz}px");
            // Net icon also renders cleanly at every DPI size.
            let net = metric_icon_spec(&st, TrayMetric::NetIn);
            assert_eq!(render_metric_icon_bgra_sized(&net, sz).len(), sz * sz * 4);
            // Mini gauge renders cleanly at every DPI size.
            assert_eq!(render_mini_gauge_bgra_sized(45, 70, sz).len(), sz * sz * 4);
        }
    }
}
