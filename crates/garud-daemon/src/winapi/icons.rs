//! Safe-bounded process icon extraction.
//!
//! Sources, in order:
//! 1. UWP/MSIX package logo (`Square44x44Logo`) when the process has package
//!    identity and its package folder is readable.
//! 2. Shell/executable icon via `SHGetFileInfoW`, with a clean
//!    `ExtractIconExW` fallback.
//! 3. Live top-level window icon via `SendMessageTimeoutW(WM_GETICON)` and
//!    `GetClassLongPtrW`.
//!
//! Every owned HICON, HBITMAP, HDC, process handle, and GDI+ token is released
//! on every path. Icons borrowed from windows or window classes are never
//! destroyed here.

use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, HWND, LPARAM, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
    BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HDC, RGBQUAD,
};
use windows_sys::Win32::Graphics::GdiPlus::{
    GdipCreateBitmapFromFile, GdipCreateHICONFromBitmap, GdipDisposeImage, GdiplusShutdown,
    GdiplusStartup, GdiplusStartupInput, GpBitmap, GpImage, Ok as GDI_PLUS_OK,
};
use windows_sys::Win32::Storage::Packaging::Appx::{
    GetPackageFullName, GetPackagePathByFullName,
};
use windows_sys::Win32::System::Com::{
    CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_sys::Win32::UI::Shell::{
    ExtractIconExW, SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, EnumWindows, GetClassLongPtrW, GetIconInfo, GetWindowThreadProcessId, HICON,
    ICONINFO, ICON_BIG, ICON_SMALL, ICON_SMALL2, IsWindowVisible, SendMessageTimeoutW,
    GCLP_HICON, GCLP_HICONSM, SMTO_ABORTIFHUNG, WM_GETICON,
};

/// Serializes shell icon lookups cleanly across worker/test threads.
static SHELL_ICON_LOCK: Mutex<()> = Mutex::new(());

/// Target icon dimensions sent to `garud-ui`.
pub const ICON_SIZE: u16 = 24;

struct ComGuard {
    uninit: bool,
}

impl ComGuard {
    fn enter() -> Self {
        // SAFETY: `COINIT_APARTMENTTHREADED` initializes STA COM for the current thread.
        let hr = unsafe { CoInitializeEx(ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        // `S_OK` (0) and `S_FALSE` (1) both require a matching `CoUninitialize`.
        Self {
            uninit: hr == 0 || hr == 1,
        }
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.uninit {
            // SAFETY: matched to `CoInitializeEx` returning `S_OK` or `S_FALSE`.
            unsafe {
                CoUninitialize();
            }
        }
    }
}

struct GdiplusGuard {
    token: usize,
}

impl GdiplusGuard {
    fn enter() -> Option<Self> {
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            DebugEventCallback: 0,
            SuppressBackgroundThread: 0,
            SuppressExternalCodecs: 0,
        };
        let mut token = 0usize;
        // SAFETY: `input` and `token` are valid stack values; null output is
        // allowed when background threads are not suppressed.
        let status = unsafe { GdiplusStartup(&mut token, &input, ptr::null_mut()) };
        if status == GDI_PLUS_OK && token != 0 {
            Some(Self { token })
        } else {
            None
        }
    }
}

impl Drop for GdiplusGuard {
    fn drop(&mut self) {
        // SAFETY: `token` came from a successful `GdiplusStartup`.
        unsafe {
            GdiplusShutdown(self.token);
        }
    }
}

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle came from `OpenProcess` and is closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Extracts a 24x24 RGBA icon for a live process.
///
/// Package identity is checked first so UWP/MSIX apps get their manifest
/// `Square44x44Logo` asset; otherwise the executable's shell icon is used, and
/// finally the icon of any visible top-level window owned by `pid`.
pub fn extract_process_icon(pid: u32, path: &str) -> Option<(u16, u16, Vec<u8>)> {
    if let Some(icon) = extract_package_logo(pid) {
        return Some(icon);
    }
    if let Some(icon) = extract_exe_icon(path) {
        return Some(icon);
    }
    extract_window_icon(pid)
}

/// Extracts a 24x24 RGBA icon from a local executable path, returning `None`
/// for virtual system entries, packaged apps without classic Win32 icon
/// resources, or inaccessible files.
pub fn extract_exe_icon(path: &str) -> Option<(u16, u16, Vec<u8>)> {
    if !path.contains('\\') || !Path::new(path).exists() {
        return None;
    }
    let _lock = SHELL_ICON_LOCK.lock().ok()?;
    let _com = ComGuard::enter();
    let wide = to_wide_nul(path);

    let mut shfi = SHFILEINFOW {
        hIcon: ptr::null_mut(),
        iIcon: 0,
        dwAttributes: 0,
        szDisplayName: [0; 260],
        szTypeName: [0; 80],
    };
    // SAFETY: `wide` is NUL-terminated; `shfi` matches `SHFILEINFOW`.
    let ok = unsafe {
        SHGetFileInfoW(
            wide.as_ptr(),
            0,
            &mut shfi,
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if ok != 0 {
        if let Some(icon) = finalize_owned_hicon(shfi.hIcon) {
            return Some(icon);
        }
    }

    let mut large: HICON = ptr::null_mut();
    let mut small: HICON = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated; `large` and `small` receive owned icon handles.
    let extracted = unsafe { ExtractIconExW(wide.as_ptr(), 0, &mut large, &mut small, 1) };
    let large_icon = finalize_owned_hicon(large);
    let small_icon = finalize_owned_hicon(small);
    if extracted > 0 {
        large_icon.or(small_icon)
    } else {
        None
    }
}

fn package_root_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: OpenProcess takes a PID and returns a handle or null.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let process = OwnedHandle(raw);

    let mut name_len: u32 = 0;
    // SAFETY: a null buffer asks for the required length; the handle is live.
    let status = unsafe { GetPackageFullName(process.0, &mut name_len, ptr::null_mut()) };
    if status != ERROR_INSUFFICIENT_BUFFER || name_len == 0 || name_len > 4096 {
        return None;
    }
    let mut full_name = vec![0u16; name_len as usize];
    // SAFETY: `full_name` has room for `name_len` UTF-16 units.
    let status = unsafe { GetPackageFullName(process.0, &mut name_len, full_name.as_mut_ptr()) };
    if status != ERROR_SUCCESS {
        return None;
    }
    let name_end = full_name
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(full_name.len());
    if name_end == 0 {
        return None;
    }
    full_name.truncate(name_end);
    full_name.push(0);

    let mut path_len: u32 = 0;
    // SAFETY: `full_name` is NUL-terminated; a null buffer asks for the size.
    let status =
        unsafe { GetPackagePathByFullName(full_name.as_ptr(), &mut path_len, ptr::null_mut()) };
    if status != ERROR_INSUFFICIENT_BUFFER || path_len == 0 || path_len > 32_768 {
        return None;
    }
    let mut path_buf = vec![0u16; path_len as usize];
    // SAFETY: `path_buf` has room for `path_len` UTF-16 units.
    let status =
        unsafe { GetPackagePathByFullName(full_name.as_ptr(), &mut path_len, path_buf.as_mut_ptr()) };
    if status != ERROR_SUCCESS {
        return None;
    }
    let end = path_buf
        .iter()
        .position(|&ch| ch == 0)
        .unwrap_or(path_buf.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&path_buf[..end]))
}

fn extract_package_logo(pid: u32) -> Option<(u16, u16, Vec<u8>)> {
    let package_path = package_root_for_pid(pid)?;
    let logo = resolve_package_logo(&package_path)?;
    load_png_icon(&logo)
}

fn resolve_package_logo(package_path: &str) -> Option<PathBuf> {
    let package_dir = Path::new(package_path);
    let manifest = package_dir.join("AppxManifest.xml");
    let xml = std::fs::read_to_string(manifest).ok()?;
    let logo_rel = xml_attribute(&xml, "Square44x44Logo")?;
    let normalized = logo_rel.replace('/', "\\");
    let direct = package_dir.join(&normalized);
    if direct.is_file() {
        return Some(direct);
    }

    // The manifest names the unqualified asset; Windows ships qualified files
    // such as `Square44x44Logo.targetsize-24_altform-unplated.png`.
    let declared = Path::new(&normalized);
    let stem = declared.file_stem()?.to_string_lossy().to_ascii_lowercase();
    let ext = declared
        .extension()
        .map(|ext| ext.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_else(|| "png".to_string());
    let parent = declared.parent().unwrap_or_else(|| Path::new(""));
    let dir = package_dir.join(parent);
    let entries = std::fs::read_dir(dir).ok()?;
    let suffix = format!(".{ext}");
    let mut best: Option<(u8, PathBuf)> = None;
    for entry in entries.flatten() {
        let candidate = entry.path();
        if !candidate.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if !name.starts_with(&stem) || !name.ends_with(&suffix) {
            continue;
        }
        let rank = if name.contains("targetsize-24") && name.contains("unplated") {
            0
        } else if name.contains("targetsize-24") {
            1
        } else if name.contains("targetsize-48") || name.contains("targetsize-44") {
            2
        } else if name.contains("unplated") {
            3
        } else if name.contains("scale-100") {
            4
        } else if name.contains("scale-200") {
            5
        } else {
            6
        };
        if best.as_ref().map_or(true, |(best_rank, _)| rank < *best_rank) {
            best = Some((rank, candidate));
        }
    }
    best.map(|(_, path)| path)
}

fn xml_attribute(xml: &str, attr: &str) -> Option<String> {
    let bytes = xml.as_bytes();
    let mut offset = 0usize;
    while let Some(found) = xml[offset..].find(attr) {
        let start = offset + found;
        let end = start + attr.len();
        let before_ok = start == 0
            || matches!(
                bytes[start - 1],
                b' ' | b'\t' | b'\r' | b'\n' | b'<'
            );
        let mut cursor = end;
        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if before_ok && cursor < bytes.len() && bytes[cursor] == b'=' {
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
            if cursor < bytes.len() && (bytes[cursor] == b'"' || bytes[cursor] == b'\'') {
                let quote = bytes[cursor];
                let value_start = cursor + 1;
                if let Some(rel_end) = xml[value_start..].find(char::from(quote)) {
                    let raw = xml[value_start..value_start + rel_end].trim();
                    if !raw.is_empty() {
                        return Some(decode_xml_entities(raw));
                    }
                }
            }
        }
        offset = end;
    }
    None
}

fn decode_xml_entities(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
}

fn load_png_icon(path: &Path) -> Option<(u16, u16, Vec<u8>)> {
    let _gdiplus = GdiplusGuard::enter()?;
    let wide = to_wide_nul(&path.to_string_lossy());
    let mut bitmap: *mut GpBitmap = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated; `bitmap` is a valid out pointer.
    let status = unsafe { GdipCreateBitmapFromFile(wide.as_ptr(), &mut bitmap) };
    if status != GDI_PLUS_OK || bitmap.is_null() {
        return None;
    }
    let mut hicon: HICON = ptr::null_mut();
    // SAFETY: `bitmap` is live; `hicon` receives an owned icon handle.
    let status = unsafe { GdipCreateHICONFromBitmap(bitmap, &mut hicon) };
    // SAFETY: `bitmap` came from `GdipCreateBitmapFromFile` and is disposed once.
    unsafe {
        GdipDisposeImage(bitmap as *mut GpImage);
    }
    if status != GDI_PLUS_OK || hicon.is_null() {
        return None;
    }
    let rgba = hicon_to_rgba(hicon);
    // SAFETY: `hicon` came from `GdipCreateHICONFromBitmap` and is destroyed once.
    unsafe {
        DestroyIcon(hicon);
    }
    finalize_icon(rgba)
}

struct WindowEnum {
    pid: u32,
    hwnds: Vec<HWND>,
}

unsafe extern "system" fn enum_visible_windows(hwnd: HWND, lparam: LPARAM) -> i32 {
    if lparam == 0 || hwnd.is_null() {
        return 1;
    }
    // SAFETY: `lparam` points to a live `WindowEnum` for the duration of the call.
    let ctx = unsafe { &mut *(lparam as *mut WindowEnum) };
    if ctx.hwnds.len() >= 16 {
        return 0;
    }
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` is live and `pid` is a valid out pointer.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == ctx.pid {
        // SAFETY: `hwnd` is live; `IsWindowVisible` does not send messages.
        let visible = unsafe { IsWindowVisible(hwnd) } != 0;
        if visible {
            ctx.hwnds.push(hwnd);
            if ctx.hwnds.len() >= 16 {
                return 0;
            }
        }
    }
    1
}

fn extract_window_icon(pid: u32) -> Option<(u16, u16, Vec<u8>)> {
    if pid == 0 {
        return None;
    }
    let mut ctx = WindowEnum {
        pid,
        hwnds: Vec::new(),
    };
    // SAFETY: `ctx` stays live for the duration of `EnumWindows`.
    unsafe {
        EnumWindows(
            Some(enum_visible_windows),
            (&mut ctx as *mut WindowEnum) as LPARAM,
        );
    }

    for hwnd in ctx.hwnds {
        for which in [ICON_BIG, ICON_SMALL2, ICON_SMALL] {
            let mut result: usize = 0;
            // SAFETY: `hwnd` is live; `SMTO_ABORTIFHUNG` bounds the wait.
            let ok = unsafe {
                SendMessageTimeoutW(
                    hwnd,
                    WM_GETICON,
                    which as WPARAM,
                    0,
                    SMTO_ABORTIFHUNG,
                    75,
                    &mut result,
                )
            };
            if ok != 0 && result != 0 {
                if let Some(icon) = finalize_borrowed_hicon(result as HICON) {
                    return Some(icon);
                }
            }
        }
        for index in [GCLP_HICON, GCLP_HICONSM] {
            // SAFETY: `hwnd` is live; the returned HICON belongs to the class.
            let raw = unsafe { GetClassLongPtrW(hwnd, index) };
            if raw != 0 {
                if let Some(icon) = finalize_borrowed_hicon(raw as HICON) {
                    return Some(icon);
                }
            }
        }
    }
    None
}

fn finalize_icon(rgba: Option<(usize, usize, Vec<u8>)>) -> Option<(u16, u16, Vec<u8>)> {
    let (width, height, pixels) = rgba?;
    if width == 0
        || height == 0
        || pixels.len() != width.saturating_mul(height).saturating_mul(4)
        || pixels.chunks_exact(4).all(|px| px[3] == 0)
    {
        return None;
    }
    Some(resize_rgba_box(&pixels, width, height, ICON_SIZE, ICON_SIZE))
}

fn finalize_owned_hicon(hicon: HICON) -> Option<(u16, u16, Vec<u8>)> {
    if hicon.is_null() {
        return None;
    }
    let rgba = hicon_to_rgba(hicon);
    // SAFETY: `hicon` was returned owned to us and is destroyed exactly once.
    unsafe {
        DestroyIcon(hicon);
    }
    finalize_icon(rgba)
}

fn finalize_borrowed_hicon(hicon: HICON) -> Option<(u16, u16, Vec<u8>)> {
    if hicon.is_null() {
        return None;
    }
    finalize_icon(hicon_to_rgba(hicon))
}

fn hicon_to_rgba(hicon: HICON) -> Option<(usize, usize, Vec<u8>)> {
    let mut info = ICONINFO {
        fIcon: 0,
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: ptr::null_mut(),
        hbmColor: ptr::null_mut(),
    };
    // SAFETY: `hicon` is live and `info` is a stack struct.
    let ok = unsafe { GetIconInfo(hicon, &mut info) };
    if ok == 0 {
        return None;
    }

    let result = if !info.hbmColor.is_null() {
        read_color_bitmap(info.hbmColor, info.hbmMask)
    } else {
        None
    };

    if !info.hbmColor.is_null() {
        // SAFETY: `hbmColor` came from `GetIconInfo` and is deleted once.
        unsafe {
            DeleteObject(info.hbmColor);
        }
    }
    if !info.hbmMask.is_null() {
        // SAFETY: `hbmMask` came from `GetIconInfo` and is deleted once.
        unsafe {
            DeleteObject(info.hbmMask);
        }
    }

    result
}

#[repr(C)]
struct MonoBitmapInfo {
    header: BITMAPINFOHEADER,
    colors: [RGBQUAD; 2],
}

fn read_mask_alpha(
    hdc: HDC,
    hbm_mask: *mut c_void,
    width: usize,
    height: usize,
) -> Option<Vec<u8>> {
    if hbm_mask.is_null() || width == 0 || height == 0 {
        return None;
    }
    let stride = ((width + 31) / 32) * 4;
    let mut bits = vec![0u8; stride.checked_mul(height)?];
    let mut info = MonoBitmapInfo {
        header: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            biHeight: -(height as i32),
            biPlanes: 1,
            biBitCount: 1,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 2,
            biClrImportant: 2,
        },
        colors: [
            RGBQUAD {
                rgbBlue: 0,
                rgbGreen: 0,
                rgbRed: 0,
                rgbReserved: 0,
            },
            RGBQUAD {
                rgbBlue: 255,
                rgbGreen: 255,
                rgbRed: 255,
                rgbReserved: 0,
            },
        ],
    };
    // SAFETY: `hdc` and `hbm_mask` are live; `bits` has `stride * height` bytes.
    let lines = unsafe {
        GetDIBits(
            hdc,
            hbm_mask,
            0,
            height as u32,
            bits.as_mut_ptr().cast::<c_void>(),
            (&mut info as *mut MonoBitmapInfo).cast::<BITMAPINFO>(),
            DIB_RGB_COLORS,
        )
    };
    if lines != height as i32 {
        return None;
    }
    let mut alpha = vec![0u8; width * height];
    for y in 0..height {
        let row = &bits[y * stride..(y + 1) * stride];
        for x in 0..width {
            let bit = (row[x / 8] >> (7 - (x & 7))) & 1;
            alpha[y * width + x] = if bit != 0 { 0 } else { 255 };
        }
    }
    Some(alpha)
}

fn read_color_bitmap(
    hbm_color: *mut c_void,
    hbm_mask: *mut c_void,
) -> Option<(usize, usize, Vec<u8>)> {
    let mut bmp = BITMAP::default();
    // SAFETY: `hbm_color` is a valid HBITMAP.
    let got = unsafe {
        GetObjectW(
            hbm_color,
            size_of::<BITMAP>() as i32,
            (&mut bmp as *mut BITMAP).cast::<c_void>(),
        )
    };
    if got == 0 || bmp.bmWidth <= 0 || bmp.bmHeight <= 0 || bmp.bmWidth > 512 || bmp.bmHeight > 512
    {
        return None;
    }

    let width = bmp.bmWidth as usize;
    let height = bmp.bmHeight as usize;

    // SAFETY: CreateCompatibleDC(null) creates a memory DC compatible with the screen.
    let hdc = unsafe { CreateCompatibleDC(ptr::null_mut()) };
    if hdc.is_null() {
        return None;
    }

    let mut info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width as i32,
            biHeight: -(height as i32), // top-down scanlines
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        },
        bmiColors: [RGBQUAD::default()],
    };

    let mut buf = vec![0u8; width * height * 4];
    // SAFETY: `hdc` and `hbm_color` are live; `buf` holds exact `width * height * 4` bytes.
    let lines = unsafe {
        GetDIBits(
            hdc,
            hbm_color,
            0,
            height as u32,
            buf.as_mut_ptr().cast::<c_void>(),
            &mut info,
            DIB_RGB_COLORS,
        )
    };

    let all_zero_alpha = buf.chunks_exact(4).all(|px| px[3] == 0);
    let mask_alpha = if lines != 0 && all_zero_alpha {
        read_mask_alpha(hdc, hbm_mask, width, height)
    } else {
        None
    };

    // SAFETY: `hdc` came from `CreateCompatibleDC` and is deleted once here.
    unsafe {
        DeleteDC(hdc);
    }

    if lines == 0 {
        return None;
    }

    for (idx, px) in buf.chunks_exact_mut(4).enumerate() {
        px.swap(0, 2); // BGRA -> RGBA
        if all_zero_alpha {
            px[3] = match &mask_alpha {
                Some(alpha) => alpha[idx],
                None => 255,
            };
        }
    }

    Some((width, height, buf))
}

fn resize_rgba_box(src: &[u8], src_w: usize, src_h: usize, dst_w: u16, dst_h: u16) -> (u16, u16, Vec<u8>) {
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    if src_w == dw && src_h == dh {
        return (dst_w, dst_h, src.to_vec());
    }
    let mut out = vec![0u8; dw * dh * 4];
    for y in 0..dh {
        let y0 = (y * src_h) / dh;
        let y1 = (((y + 1) * src_h) / dh).max(y0 + 1).min(src_h);
        for x in 0..dw {
            let x0 = (x * src_w) / dw;
            let x1 = (((x + 1) * src_w) / dw).max(x0 + 1).min(src_w);
            let mut sum = [0u64; 4];
            let mut count = 0u64;
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let i = (sy * src_w + sx) * 4;
                    sum[0] += u64::from(src[i]);
                    sum[1] += u64::from(src[i + 1]);
                    sum[2] += u64::from(src[i + 2]);
                    sum[3] += u64::from(src[i + 3]);
                    count += 1;
                }
            }
            let di = (y * dw + x) * 4;
            let div = count.max(1);
            out[di] = (sum[0] / div) as u8;
            out[di + 1] = (sum[1] / div) as u8;
            out[di + 2] = (sum[2] / div) as u8;
            out[di + 3] = (sum[3] / div) as u8;
        }
    }
    (dst_w, dst_h, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_or_virtual_paths_return_none_without_panic() {
        assert!(extract_exe_icon("System").is_none());
        assert!(extract_exe_icon("Registry").is_none());
        let missing = std::env::temp_dir().join("garud_missing_app.exe");
        assert!(extract_exe_icon(&missing.to_string_lossy()).is_none());
    }

    #[test]
    fn extracts_icon_from_windows_explorer_when_present() {
        let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR"))
        else {
            return;
        };
        let candidate = std::path::PathBuf::from(root).join("explorer.exe");
        let candidate = candidate.to_string_lossy();
        if std::path::Path::new(candidate.as_ref()).exists() {
            if let Some((w, h, rgba)) = extract_exe_icon(&candidate) {
                assert_eq!((w, h), (ICON_SIZE, ICON_SIZE));
                assert_eq!(rgba.len(), usize::from(w) * usize::from(h) * 4);
                assert!(rgba.iter().any(|&b| b > 0));
                assert!(rgba.chunks_exact(4).any(|px| px[3] > 0));
            }
        }
    }

    #[test]
    fn manifest_attribute_parser_handles_single_and_double_quotes() {
        let xml = r#"<Package><Applications><Application><uap:VisualElements
            Square44x44Logo="Assets\Square44x44Logo.png" /></Application></Applications></Package>"#;
        assert_eq!(
            xml_attribute(xml, "Square44x44Logo").as_deref(),
            Some(r"Assets\Square44x44Logo.png")
        );
        let single = "<VisualElements Square44x44Logo = 'Assets/Logo&amp;1.png' />";
        assert_eq!(
            xml_attribute(single, "Square44x44Logo").as_deref(),
            Some("Assets/Logo&1.png")
        );
    }
}
