//! Garud desktop interface.
//!
//! The window runs as an unprivileged user process. It talks to the daemon only
//! over the Named Pipe `\\.\pipe\garud_ipc` on a single background worker
//! thread so the UI never blocks.
//!
//! `#![forbid(unsafe_code)]` is enforced at the crate root.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#![forbid(unsafe_code)]

mod app;
mod apps_dir;
mod branding;
mod charts;
mod icons;
mod inspector;
mod lanes;
mod motion;
mod pipe_client;
mod process_table;
mod theme;
mod updater;

#[cfg(not(target_os = "windows"))]
compile_error!("garud-ui currently targets Windows only");

use std::process::ExitCode;
use std::sync::Arc;

use core_ipc::PROTOCOL_VERSION;
use eframe::egui_wgpu::{
    wgpu, WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew,
};

fn adapter_rank(device_type: wgpu::DeviceType) -> u8 {
    match device_type {
        wgpu::DeviceType::IntegratedGpu => 0,
        wgpu::DeviceType::DiscreteGpu => 1,
        wgpu::DeviceType::VirtualGpu => 2,
        wgpu::DeviceType::Cpu => 3,
        wgpu::DeviceType::Other => 4,
    }
}

fn select_surface_adapter(
    adapters: &[wgpu::Adapter],
    compatible_surface: Option<&wgpu::Surface<'_>>,
) -> Result<wgpu::Adapter, String> {
    let mut candidates: Vec<&wgpu::Adapter> = adapters
        .iter()
        .filter(|adapter| {
            compatible_surface.map_or(true, |surface| adapter.is_surface_supported(surface))
        })
        .collect();

    if candidates.is_empty() {
        return Err(format!(
            "no surface-compatible wgpu adapter found among {} enumerated adapter(s)",
            adapters.len()
        ));
    }

    candidates.sort_by_key(|adapter| adapter_rank(adapter.get_info().device_type));
    let chosen = candidates[0].clone();
    let info = chosen.get_info();
    eprintln!(
        "garud-ui: using wgpu adapter '{}' ({:?}, {:?})",
        info.name, info.backend, info.device_type
    );
    Ok(chosen)
}

fn device_descriptor_low_mem(adapter: &wgpu::Adapter) -> wgpu::DeviceDescriptor<'static> {
    let base_limits = if adapter.get_info().backend == wgpu::Backend::Gl {
        wgpu::Limits::downlevel_webgl2_defaults()
    } else {
        wgpu::Limits::default()
    };
    const MB: u64 = 1024 * 1024;
    wgpu::DeviceDescriptor {
        label: Some("garud-ui wgpu device"),
        required_limits: wgpu::Limits {
            max_texture_dimension_2d: 8192,
            ..base_limits
        },
        // Default `MemoryHints::Performance` reserves 128 MB device / 64 MB host
        // initial sub-allocation blocks on DX12. Keep pools compact for a 2D UI.
        memory_hints: wgpu::MemoryHints::Manual {
            suballocated_device_memory_block_size: (4 * MB)..(8 * MB),
        },
        ..Default::default()
    }
}

fn log_wgpu_memory(cc: &eframe::CreationContext<'_>) {
    let Some(rs) = cc.wgpu_render_state.as_ref() else {
        return;
    };
    let info = rs.adapter.get_info();
    eprintln!(
        "garud-ui: active adapter '{}' ({:?}, {:?}); RenderState.available_adapters={}",
        info.name,
        info.backend,
        info.device_type,
        rs.available_adapters.len()
    );
    match rs.device.generate_allocator_report() {
        Some(report) => {
            let alloc_mb = report.total_allocated_bytes as f64 / (1024.0 * 1024.0);
            let res_mb = report.total_reserved_bytes as f64 / (1024.0 * 1024.0);
            eprintln!(
                "garud-ui: wgpu allocator report: allocated={alloc_mb:.2} MB ({} B), reserved={res_mb:.2} MB ({} B), allocations={}, blocks={}",
                report.total_allocated_bytes,
                report.total_reserved_bytes,
                report.allocations.len(),
                report.blocks.len()
            );
        }
        None => {
            eprintln!("garud-ui: wgpu allocator report unavailable on this backend");
        }
    }
}

fn select_fallback_adapter(
    adapters: &[wgpu::Adapter],
    compatible_surface: Option<&wgpu::Surface<'_>>,
) -> Result<wgpu::Adapter, String> {
    let mut candidates: Vec<&wgpu::Adapter> = adapters
        .iter()
        .filter(|adapter| {
            compatible_surface.map_or(true, |surface| adapter.is_surface_supported(surface))
        })
        .collect();

    if candidates.is_empty() {
        return Err(format!(
            "no surface-compatible fallback adapter found among {} enumerated adapter(s)",
            adapters.len()
        ));
    }

    // Prefer software rasterizer (D3D12 WARP / Microsoft Basic Render Driver) only.
    candidates.retain(|adapter| adapter.get_info().device_type == wgpu::DeviceType::Cpu);
    let Some(chosen) = candidates.first().map(|a| (*a).clone()) else {
        return Err(format!(
            "no surface-compatible software (WARP) adapter found among {} enumerated adapter(s)",
            adapters.len()
        ));
    };
    let info = chosen.get_info();
    eprintln!(
        "garud-ui: using fallback wgpu adapter '{}' ({:?}, {:?})",
        info.name, info.backend, info.device_type
    );
    Ok(chosen)
}

fn build_native_options(backends: wgpu::Backends, force_fallback: bool) -> eframe::NativeOptions {
    let mut wgpu_setup = WgpuSetupCreateNew::without_display_handle();
    wgpu_setup.instance_descriptor.backends = backends;
    wgpu_setup.power_preference = wgpu::PowerPreference::LowPower;
    wgpu_setup.native_adapter_selector = Some(Arc::new(if force_fallback {
        select_fallback_adapter
    } else {
        select_surface_adapter
    }));
    wgpu_setup.device_descriptor = Arc::new(device_descriptor_low_mem);

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1280.0, 900.0])
        .with_min_inner_size([520.0, 480.0])
        .with_decorations(false)
        .with_title("Garud");
    if let Some(icon) = branding::window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Wgpu,
        wgpu_options: WgpuConfiguration {
            wgpu_setup: WgpuSetup::CreateNew(wgpu_setup),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[cfg(target_os = "windows")]
fn win32_hwnd(cc: &eframe::CreationContext<'_>) -> Option<isize> {
    use eframe::egui_wgpu::wgpu::rwh::{HasWindowHandle, RawWindowHandle};
    match cc.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(handle) => Some(handle.hwnd.get()),
        _ => None,
    }
}

fn run_with_backends(backends: wgpu::Backends, force_fallback: bool) -> eframe::Result {
    let options = build_native_options(backends, force_fallback);
    eframe::run_native(
        "Garud",
        options,
        Box::new(|cc| {
            log_wgpu_memory(cc);
            theme::install_fonts(&cc.egui_ctx);
            let hwnd = win32_hwnd(cc);
            let snap_ctx = cc.egui_ctx.clone();
            let snap =
                hwnd.and_then(|h| garud_snap::attach(h, move || snap_ctx.request_repaint()));
            let tray_ctx = cc.egui_ctx.clone();
            let tray =
                hwnd.and_then(|h| garud_tray::start(h, move || tray_ctx.request_repaint()));
            Ok(Box::new(app::GarudApp::new(cc.egui_ctx.clone(), snap, tray)))
        }),
    )
}

fn main() -> ExitCode {
    println!("garud-ui {PROTOCOL_VERSION}");

    let elevated_handoff = std::env::args().any(|arg| arg == "--elevated-handoff");
    let _single_instance = match garud_tray::acquire_single_instance_with_wait(elevated_handoff) {
        Some(guard) => guard,
        None => {
            eprintln!("garud-ui: already running; focusing existing window");
            return ExitCode::SUCCESS;
        }
    };

    // AGENTS.md Rule Set 2.1: wgpu with the DirectX 12 backend on Windows.
    match run_with_backends(wgpu::Backends::DX12, false) {
        Ok(()) => ExitCode::SUCCESS,
        Err(dx12_err) => {
            eprintln!("garud-ui: DX12 startup failed ({dx12_err}); retrying with primary backends");
            match run_with_backends(wgpu::Backends::PRIMARY, false) {
                Ok(()) => ExitCode::SUCCESS,
                Err(primary_err) => {
                    eprintln!(
                        "garud-ui: primary backend startup failed ({primary_err}); retrying with D3D12 software (WARP) fallback"
                    );
                    match run_with_backends(wgpu::Backends::DX12, true) {
                        Ok(()) => ExitCode::SUCCESS,
                        Err(warp_err) => {
                            eprintln!("the Garud window could not start: {warp_err}");
                            ExitCode::FAILURE
                        }
                    }
                }
            }
        }
    }
}
