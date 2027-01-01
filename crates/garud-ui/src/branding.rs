//! Self-contained Garud branding assets decoded safely from `assets/garud.ico`.
//!
//! Uses `include_bytes!` with zero runtime files beside the executable and zero
//! extra image-decoding crates.

use std::time::{Duration, Instant};

use crate::theme::Theme;

/// Embedded multi-size Windows icon (16, 24, 32, 48, 64, 256 px):
/// transparent background, auto-trimmed around `assets/garud-icon.svg` with
/// ~5.5% uniform margin (~89% fill) and zero baked-in dark plate.
const GARUD_ICO: &[u8] = include_bytes!("../../../assets/garud.ico");

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Decodes an uncompressed 32-bit BGRA DIB entry from a `.ico` buffer into top-down RGBA.
pub fn decode_ico_dib_rgba(bytes: &[u8], target_size: u16) -> Option<egui::IconData> {
    let reserved = read_u16_le(bytes, 0)?;
    let ico_type = read_u16_le(bytes, 2)?;
    let count = usize::from(read_u16_le(bytes, 4)?);
    if reserved != 0 || ico_type != 1 || count == 0 {
        return None;
    }

    for idx in 0..count {
        let entry_off = 6 + idx * 16;
        let raw_w = *bytes.get(entry_off)?;
        let raw_h = *bytes.get(entry_off + 1)?;
        let w = if raw_w == 0 { 256u16 } else { u16::from(raw_w) };
        let h = if raw_h == 0 { 256u16 } else { u16::from(raw_h) };
        if w != target_size || h != target_size {
            continue;
        }
        let res_len = usize::try_from(read_u32_le(bytes, entry_off + 8)?).ok()?;
        let res_off = usize::try_from(read_u32_le(bytes, entry_off + 12)?).ok()?;
        let dib = bytes.get(res_off..res_off.checked_add(res_len)?)?;

        let header_size = usize::try_from(read_u32_le(dib, 0)?).ok()?;
        if header_size < 40 || dib.len() < header_size {
            return None;
        }
        let bi_width = read_u32_le(dib, 4)?;
        let bi_height = read_u32_le(dib, 8)?;
        let bi_bit_count = read_u16_le(dib, 14)?;
        let bi_compression = read_u32_le(dib, 16)?;
        if bi_width != u32::from(w)
            || bi_height != u32::from(h) * 2
            || bi_bit_count != 32
            || bi_compression != 0
        {
            return None;
        }

        let side = usize::from(w);
        let pixel_bytes = side.checked_mul(side)?.checked_mul(4)?;
        let xor = dib.get(header_size..header_size.checked_add(pixel_bytes)?)?;
        let mut rgba = vec![0u8; pixel_bytes];
        for y in 0..side {
            let src_y = side - 1 - y; // DIB rows are bottom-up
            for x in 0..side {
                let si = (src_y * side + x) * 4;
                let di = (y * side + x) * 4;
                rgba[di] = xor[si + 2]; // R
                rgba[di + 1] = xor[si + 1]; // G
                rgba[di + 2] = xor[si]; // B
                rgba[di + 3] = xor[si + 3]; // A
            }
        }
        return Some(egui::IconData {
            rgba,
            width: u32::from(w),
            height: u32::from(h),
        });
    }
    None
}

/// Returns the 64x64 transparent auto-trimmed icon for `ViewportBuilder::with_icon`.
pub fn window_icon() -> Option<egui::IconData> {
    decode_ico_dib_rgba(GARUD_ICO, 64).or_else(|| decode_ico_dib_rgba(GARUD_ICO, 48))
}

/// Full unit UV rect since `assets/garud.ico` is already auto-trimmed tightly
/// with transparent padding and no dark plate.
pub(crate) fn logo_uv_crop() -> egui::Rect {
    egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0))
}

/// Lazily uploads and caches the 64x64 Garud logo texture inside `egui` context data.
pub(crate) fn brand_logo_texture(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let key = egui::Id::unique("garud_brand_logo_tex");
    if let Some(tex) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(key)) {
        return Some(tex);
    }
    let icon = decode_ico_dib_rgba(GARUD_ICO, 64)?;
    let image = egui::ColorImage::from_rgba_unmultiplied(
        [icon.width as usize, icon.height as usize],
        &icon.rgba,
    );
    let tex = ctx.load_texture("garud_brand_logo", image, egui::TextureOptions::LINEAR);
    ctx.data_mut(|d| d.insert_temp(key, tex.clone()));
    Some(tex)
}

/// Renders the embedded transparent Garud logo mark cleanly with no overlaid
/// badge, rounded-square plate, or status dot on top of the artwork.
pub fn render_brand_mark(ui: &mut egui::Ui, theme: &Theme, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());

    if let Some(tex) = brand_logo_texture(ui.ctx()) {
        egui::Image::from_texture(&tex)
            .uv(logo_uv_crop())
            .paint_at(ui, rect);
    } else {
        ui.painter()
            .rect_filled(rect, egui::CornerRadius::same(5), theme.palette.accent);
    }
}

/// Renders a calm live/paused/offline status dot to sit beside the wordmark
/// (emerald pulse per incoming live sample, muted grey when paused, amber when offline).
pub fn render_status_dot(
    ui: &mut egui::Ui,
    theme: &Theme,
    online: bool,
    paused: bool,
    last_sample: Option<Instant>,
) {
    let (status_color, status_tip) = if !online {
        (theme.subsystem.temp, "Offline — waiting for background service")
    } else if paused {
        (theme.palette.text_secondary, "Live UI stream paused")
    } else {
        (theme.palette.success, "Live")
    };

    let (rect, resp) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    let center = rect.center();

    let mut pulse = 0.0_f32;
    if online && !paused {
        if let Some(at) = last_sample {
            let age = at.elapsed().as_secs_f32();
            if age < 0.55 {
                pulse = 1.0 - (age / 0.55);
                ui.ctx().request_repaint_after(Duration::from_millis(33));
            }
        }
    }

    let painter = ui.painter();
    if pulse > 0.0 {
        painter.circle_filled(
            center,
            3.5 + pulse * 3.0,
            status_color.gamma_multiply(0.30 * pulse),
        );
    }
    painter.circle_filled(center, 3.4, status_color);
    resp.on_hover_text(status_tip);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_ico_contains_all_expected_sizes() {
        assert!(decode_ico_dib_rgba(GARUD_ICO, 16).is_some());
        assert!(decode_ico_dib_rgba(GARUD_ICO, 24).is_some());
        assert!(decode_ico_dib_rgba(GARUD_ICO, 32).is_some());
        assert!(decode_ico_dib_rgba(GARUD_ICO, 48).is_some());
        let icon64 = decode_ico_dib_rgba(GARUD_ICO, 64).expect("64x64 DIB entry missing");
        assert_eq!(icon64.width, 64);
        assert_eq!(icon64.height, 64);
        assert_eq!(icon64.rgba.len(), 64 * 64 * 4);
        // Ensure transparent rounded corners and opaque interior pixels.
        assert_eq!(icon64.rgba[3], 0);
        assert!(icon64.rgba.iter().skip(3).step_by(4).any(|&a| a == 255));
    }

    #[test]
    fn ico_directory_includes_256px_png_entry() {
        let count = usize::from(read_u16_le(GARUD_ICO, 4).unwrap_or(0));
        assert_eq!(count, 6);
        let has_256 = (0..count).any(|idx| {
            let off = 6 + idx * 16;
            GARUD_ICO.get(off) == Some(&0) && GARUD_ICO.get(off + 1) == Some(&0)
        });
        assert!(has_256);
    }
}

